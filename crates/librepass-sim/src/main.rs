//! LibrePass Simulator — GPUI desktop app emulating a passkey hardware token
//! (virtual 4x3 keypad + 128x64 OLED) driven by the `librekey-core` board
//! platform seam.

use std::path::PathBuf;

use clap::Parser;
use gpui_kit::component::scroll::ScrollbarMode;
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{
    App, AppContext, Bounds, TaskExt, TitlebarOptions, WindowBounds, WindowOptions, px, size,
};
use librepass_core::config;
use librepass_sim::sim::{Sim, SimConfig};
use librepass_sim::ui::SimView;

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
    /// (Chrome) can use it directly. Linux: `/dev/uhid` via uhid. macOS: needs
    /// the `com.apple.developer.hid.virtual.device` entitlement.
    #[arg(long)]
    hid: bool,
}

fn main() {
    let args = Args::parse();
    let vault = args
        .vault
        .unwrap_or_else(|| config::vault_path(&config::default_data_dir()));
    let mut cfg = SimConfig::new(&vault);
    cfg.passphrase = args.passphrase;
    cfg.onboard_pin = !args.client_pin;
    cfg.tcp_addr = args.tcp;
    cfg.hid = args.hid;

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
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                None,
                size(px(1140.), px(860.)),
                cx,
            ))),
            titlebar: Some(TitlebarOptions {
                title: Some("LibrePass Simulator".into()),
                ..Default::default()
            }),
            window_min_size: Some(size(px(980.), px(760.))),
            ..Default::default()
        };
        gpui_kit::open_window(options, cx, move |window, cx| {
            cx.new(|cx| SimView::new(sim, window, cx))
        })
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
