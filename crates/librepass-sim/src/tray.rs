//! System tray icon for the simulator.
//!
//! Closing the simulator window hides it to the tray instead of quitting: the
//! device thread and any transport (`--hid`, `--tcp`) keep running in the
//! background, so Chrome / libfido2 can still use the passkey while the
//! window is gone. The tray menu reopens the window or quits the app.
//!
//! * macOS: `NSStatusItem`; the icon is a template image (system tints it).
//! * Windows: notification-area icon on the GPUI (win32) message loop.
//! * Linux: StatusNotifierItem via `ksni` on a worker thread — no GTK needed.

use std::cell::RefCell;

use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

const ICON_ID: &str = "librepass-sim-tray";
const MENU_SHOW: &str = "librepass-sim-tray-show";
const MENU_QUIT: &str = "librepass-sim-tray-quit";

/// Commands coming from the tray icon / menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ShowWindow,
    Quit,
}

thread_local! {
    // Tray handles must stay on the thread they were created on (the main
    // thread, where the GPUI event loop runs).
    static TRAY: RefCell<Option<TrayIcon>> = const { RefCell::new(None) };
}

/// Map a tray menu item id to a command (pure, unit-testable).
pub fn command_for(id: &str) -> Option<TrayCommand> {
    match id {
        MENU_SHOW => Some(TrayCommand::ShowWindow),
        MENU_QUIT => Some(TrayCommand::Quit),
        _ => None,
    }
}

fn rounded_rect(x: f32, y: f32, lo: f32, hi: f32, radius: f32) -> bool {
    if x < lo || x > hi || y < lo || y > hi {
        return false;
    }
    let cx = x.clamp(lo + radius, hi - radius);
    let cy = y.clamp(lo + radius, hi - radius);
    (x - cx).powi(2) + (y - cy).powi(2) <= radius * radius
}

/// Draw the tray icon: a rounded badge with a keyhole punched out.
///
/// macOS treats it as a template image (only the alpha channel matters), so
/// the badge is the opaque shape and the keyhole is transparent.
const ICON_PX: u32 = 44;

fn icon_rgba() -> Vec<u8> {
    const N: u32 = ICON_PX;
    let mut rgba = vec![0u8; (N * N * 4) as usize];
    for y in 0..N {
        for x in 0..N {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let badge = rounded_rect(fx, fy, 4.0, 40.0, 9.0);
            // Circle head of the keyhole around (22, 17) plus the stem.
            let head = (fx - 22.0).powi(2) + (fy - 17.5).powi(2) <= 6.0 * 6.0;
            let stem = (19.0..=25.0).contains(&fx) && (19.0..=32.0).contains(&fy);
            let keyhole = head || stem;
            if badge && !keyhole {
                let i = ((y * N + x) * 4) as usize;
                rgba[i] = 0x6f;
                rgba[i + 1] = 0xd3;
                rgba[i + 2] = 0xff;
                rgba[i + 3] = 255;
            }
        }
    }
    rgba
}

fn draw_icon() -> Result<Icon, String> {
    let rgba = icon_rgba();
    Icon::from_rgba_with_scale(rgba, ICON_PX, ICON_PX, 2.0)
        .map_err(|e| format!("invalid tray icon: {e}"))
}

fn tooltip_text(status: Option<(usize, Option<&str>, &str)>) -> String {
    match status {
        Some((creds, hid, state)) => {
            let hid = match hid {
                Some(backend) => format!("HID via {backend}"),
                None => "HID off".to_string(),
            };
            if state.is_empty() || state == "idle" {
                format!("LibrePass Virtual Passkey — {creds} passkey(s) — {hid}")
            } else {
                format!("LibrePass Virtual Passkey — {creds} passkey(s) — {hid} — {state}")
            }
        }
        None => "LibrePass Virtual Passkey".to_string(),
    }
}

/// Create the tray icon and menu on the current (main) thread.
///
/// Idempotent: calling it again keeps the existing icon. Must be called once
/// the event loop is running (after the first window opened).
pub fn install(tooltip: &str) -> Result<(), String> {
    if TRAY.with(|slot| slot.borrow().is_some()) {
        return Ok(());
    }
    let menu = Menu::new();
    let show = MenuItem::with_id(MENU_SHOW, "Show LibrePass", true, None);
    let quit = MenuItem::with_id(MENU_QUIT, "Quit LibrePass", true, None);
    menu.append(&show)
        .and_then(|_| menu.append(&PredefinedMenuItem::separator()))
        .and_then(|_| menu.append(&quit))
        .map_err(|e| format!("cannot build tray menu: {e}"))?;

    let icon = draw_icon()?;
    let builder = TrayIconBuilder::new()
        .with_id(ICON_ID)
        .with_tooltip(tooltip)
        .with_menu(Box::new(menu));
    #[cfg(target_os = "macos")]
    let builder = builder.with_icon_templated(icon);
    #[cfg(not(target_os = "macos"))]
    let builder = builder.with_icon(icon);

    let tray = builder
        .build()
        .map_err(|e| format!("cannot create tray icon: {e}"))?;
    TRAY.with(|slot| {
        *slot.borrow_mut() = Some(tray);
    });
    Ok(())
}

/// Update the hover tooltip (ignored on platforms without tooltip support).
pub fn set_tooltip(text: &str) {
    TRAY.with(|slot| {
        if let Some(tray) = slot.borrow().as_ref() {
            let _ = tray.set_tooltip(Some(text));
        }
    });
}

/// Format and apply the status tooltip (passkey count, HID backend and the
/// current device state, e.g. a pending touch or PIN prompt).
pub fn refresh_tooltip(creds: usize, hid_backend: Option<&str>, state: &str) {
    set_tooltip(&tooltip_text(Some((creds, hid_backend, state))));
}

/// Drain tray menu clicks / icon clicks that arrived since the last poll.
///
/// Called from the UI pump timer on the main thread.
pub fn poll() -> Vec<TrayCommand> {
    let mut commands = Vec::new();
    while let Ok(event) = MenuEvent::receiver().try_recv() {
        if let Some(cmd) = command_for(event.id().as_ref()) {
            commands.push(cmd);
        }
    }
    while let Ok(event) = TrayIconEvent::receiver().try_recv() {
        match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick { .. } => commands.push(TrayCommand::ShowWindow),
            _ => {}
        }
    }
    commands
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_ids_map_to_commands() {
        assert_eq!(command_for(MENU_SHOW), Some(TrayCommand::ShowWindow));
        assert_eq!(command_for(MENU_QUIT), Some(TrayCommand::Quit));
        assert_eq!(command_for("something-else"), None);
    }

    #[test]
    fn tooltip_mentions_passkeys_hid_and_state() {
        let text = tooltip_text(Some((3, Some("linux-uhid"), "idle")));
        assert!(text.contains("3 passkey(s)"));
        assert!(text.contains("linux-uhid"));
        assert!(!text.contains("idle"));
        let pending = tooltip_text(Some((3, Some("linux-uhid"), "Register? — waiting")));
        assert!(pending.contains("Register? — waiting"));
        let off = tooltip_text(Some((0, None, "")));
        assert!(off.contains("HID off"));
        assert_eq!(tooltip_text(None), "LibrePass Virtual Passkey");
    }

    #[test]
    fn icon_is_a_valid_template_mask() {
        let rgba = icon_rgba();
        let n = ICON_PX as usize;
        assert_eq!(rgba.len(), n * n * 4);
        let alpha = |x: usize, y: usize| rgba[(y * n + x) * 4 + 3];
        // Corners are transparent, badge area is opaque.
        assert_eq!(alpha(0, 0), 0);
        assert_eq!(alpha(n - 1, n - 1), 0);
        assert_eq!(alpha(10, 10), 255);
        // Keyhole head centre and stem are punched out.
        assert_eq!(alpha(22, 17), 0);
        assert_eq!(alpha(22, 28), 0);
        // All opaque pixels share the accent colour.
        for (i, px) in rgba.chunks_exact(4).enumerate() {
            if px[3] == 255 {
                assert_eq!(&px[..3], &[0x6f, 0xd3, 0xff], "pixel {i}");
            }
        }
    }
}
