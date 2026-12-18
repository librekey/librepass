//! LibrePass Desktop — the product GUI for the LibrePass software passkey.

use std::path::PathBuf;

use clap::Parser;
use gpui_kit::component::scroll::ScrollbarMode;
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, AppContext, Entity, Global};
use librepass_core::config;
use librepass_desktop::platform::ProductPlatform;
use librepass_desktop::ui::{self, AppView};
use librepass_runtime::{Runtime, RuntimeConfig};

#[derive(Parser, Debug)]
#[command(
    name = "librepass-desktop",
    version,
    about = "LibrePass Desktop — software passkey vault and browser approval prompts"
)]
struct Args {
    /// Passkey vault file (defaults to the LibrePass data directory's vault.dat)
    #[arg(long, value_name = "PATH")]
    vault: Option<PathBuf>,

    /// Personal items vault file (passwords / notes / cards / TOTP, .zkv format;
    /// defaults to items.zkv next to the passkey vault)
    #[arg(long, value_name = "PATH")]
    items_vault: Option<PathBuf>,

    /// LibreKey checkout used by the Hardware page (defaults to $LIBREKEY_ROOT,
    /// then the sibling ../librekey directory)
    #[arg(long, env = "LIBREKEY_ROOT", value_name = "PATH")]
    librekey_root: Option<PathBuf>,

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

    /// Expose the passkey as a virtual FIDO HID device so browsers (Chrome)
    /// can use it directly. On Linux `/dev/uhid` is tried by default; macOS
    /// needs the `com.apple.developer.hid.virtual.device` entitlement.
    #[arg(long)]
    hid: bool,

    /// Do not try to expose the virtual FIDO HID device
    #[arg(long, conflicts_with = "hid")]
    no_hid: bool,
}

/// Keeps the view (and its device thread / tray pump) alive after the main
/// window is hidden to the tray.
struct AppHandle(#[allow(dead_code)] Entity<AppView>);

impl Global for AppHandle {}

fn main() {
    let args = Args::parse();
    let vault = args
        .vault
        .unwrap_or_else(|| config::vault_path(&config::default_data_dir()));
    let items_vault = args.items_vault.unwrap_or_else(|| {
        config::items_vault_path(vault.parent().unwrap_or_else(|| std::path::Path::new(".")))
    });
    let items_passphrase = args.passphrase.clone();
    let librekey_root = librepass_hardware::resolve_root(args.librekey_root.as_deref());
    let mut cfg = RuntimeConfig::new(&vault);
    cfg.passphrase = args.passphrase;
    cfg.onboard_pin = !args.client_pin;
    cfg.tcp_addr = args.tcp;
    if cfg!(target_os = "linux") {
        cfg.hid = !args.no_hid;
        cfg.hid_optional = !args.hid;
    } else {
        cfg.hid = args.hid;
    }

    let platform = ProductPlatform::new();
    let signal = platform.signal();
    let runtime = match Runtime::spawn(cfg, platform) {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("librepass-desktop: {e}");
            std::process::exit(1);
        }
    };

    let app = gpui_kit::application().with_assets(gpui_kit::assets::Assets);
    app.run(move |cx: &mut App| {
        gpui_kit::init(cx);
        Theme::change(ThemeMode::Dark, None, cx);
        Theme::set_scrollbar_mode(ScrollbarMode::Always, cx);
        let view = cx.new(|cx| {
            AppView::new(
                runtime,
                signal,
                items_vault,
                items_passphrase,
                librekey_root,
                cx,
            )
        });
        cx.set_global(AppHandle(view.clone()));
        ui::open_main_window(&view, cx);
        cx.activate(true);
    });
}
