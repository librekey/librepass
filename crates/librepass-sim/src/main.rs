//! LibrePass Simulator — GPUI desktop app emulating a passkey hardware token
//! (virtual 4x3 keypad + 128x64 OLED) driven by the `librekey-core` board
//! platform seam.

use std::path::PathBuf;

use clap::Parser;
use gpui_kit::component::scroll::ScrollbarMode;
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, AppContext, Entity, Global};
use librepass_core::config;
use librepass_sim::sim::{Sim, SimConfig};
use librepass_sim::ui::{self, SimView};

#[derive(Parser, Debug)]
#[command(
    name = "librepass-sim",
    version,
    about = "GPUI simulator for the LibrePass software passkey: virtual keypad + OLED"
)]
struct Args {
    /// Vault file (defaults to the LibrePass data directory's vault.dat)
    #[arg(long, value_name = "PATH")]
    vault: Option<PathBuf>,

    /// Vault passphrase (prefer the LIBREPASS_PASSPHRASE environment variable)
    #[arg(
        long,
        env = "LIBREPASS_PASSPHRASE",
        hide_env_values = true,
        value_name = "PW"
    )]
    passphrase: Option<String>,

    /// Keep the vault in clientPIN mode instead of switching to onboard PIN (uv)
    #[arg(long)]
    client_pin: bool,

    /// Also expose CTAPHID over TCP on this address (e.g. 127.0.0.1:3210)
    #[arg(long, value_name = "HOST:PORT")]
    tcp: Option<String>,

    /// Expose the simulated passkey as a virtual FIDO HID device so browsers
    /// (Chrome) can use it directly. Linux: `/dev/uhid` via uhid (the default
    /// on Linux; a missing udev rule is logged and the GUI keeps running).
    /// macOS: needs the `com.apple.developer.hid.virtual.device` entitlement.
    #[arg(long)]
    hid: bool,

    /// Do not try to expose the virtual FIDO HID device (on Linux it is tried
    /// by default when available)
    #[arg(long, conflicts_with = "hid")]
    no_hid: bool,
}

/// Keeps the simulator view (and its device thread / tray pump) alive after
/// the main window is hidden to the tray.
struct AppHandle(#[allow(dead_code)] Entity<SimView>);

impl Global for AppHandle {}

fn main() {
    let args = Args::parse();
    let vault = args
        .vault
        .unwrap_or_else(|| config::vault_path(&config::default_data_dir()));
    let mut cfg = SimConfig::new(&vault);
    cfg.passphrase = args.passphrase;
    cfg.onboard_pin = !args.client_pin;
    cfg.tcp_addr = args.tcp;
    if cfg!(target_os = "linux") {
        // On Linux a virtual FIDO HID device is what makes Chrome / libfido2
        // see the simulator, so try it by default; without the udev rule the
        // GUI still starts and logs why HID is unavailable.
        cfg.hid = !args.no_hid;
        cfg.hid_optional = !args.hid;
    } else {
        cfg.hid = args.hid;
    }

    let sim = match Sim::spawn(cfg) {
        Ok(sim) => sim,
        Err(e) => {
            eprintln!("librepass-sim: {e}");
            std::process::exit(1);
        }
    };

    let app = gpui_kit::application().with_assets(gpui_kit::assets::Assets);
    app.run(move |cx: &mut App| {
        gpui_kit::init(cx);
        // Dark component theme + always-visible scrollbars (the console is a
        // vertical scroll area; its scrollbar matches the dark UI).
        Theme::change(ThemeMode::Dark, None, cx);
        Theme::set_scrollbar_mode(ScrollbarMode::Always, cx);
        let view = cx.new(|cx| SimView::new(sim, cx));
        // Keep the view alive when the window is hidden to the tray.
        cx.set_global(AppHandle(view.clone()));
        ui::open_main_window(&view, cx);
        cx.activate(true);
    });
}
