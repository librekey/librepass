//! Headless probe for the virtual FIDO HID device.
//!
//! Exposes the simulator (keypad + OLED, no window) through `/dev/uhid` and
//! prints what the authenticator is asked and what it shows, while answering
//! every prompt on the virtual keypad. Use it to watch a real browser find and
//! drive the device:
//!
//! ```sh
//! cargo run -p librepass-sim --example uhid_probe -- --seconds 120
//! # In Chrome: open a WebAuthn test page and pick the security key.
//! # chrome://device-log/ (filter: fido) shows the CTAP2 exchange and tells
//! # why a device is not used.
//! ```
//!
//! `--deny` answers touch prompts with `*` instead of `#`, `--tcp` adds the
//! CTAPHID-over-TCP bridge (for `librepass-bridge` or a CTAP client).

use std::time::{Duration, Instant};

use clap::Parser;
use librepass_sim::board::{Key, ScreenState};
use librepass_sim::sim::{Sim, SimConfig, SimEvent};

#[derive(Parser, Debug)]
#[command(
    name = "uhid_probe",
    about = "Expose the simulator as a virtual FIDO HID device and log what hosts do with it"
)]
struct Args {
    /// How long to keep the device exposed, in seconds
    #[arg(long, default_value_t = 120, value_name = "SECONDS")]
    seconds: u64,

    /// PIN to type whenever the device asks for one
    #[arg(long, default_value = "1234", value_name = "PIN")]
    pin: String,

    /// Decline touch prompts instead of confirming them
    #[arg(long)]
    deny: bool,

    /// Also expose CTAPHID over TCP on this address (e.g. 127.0.0.1:3210)
    #[arg(long, value_name = "HOST:PORT")]
    tcp: Option<String>,
}

fn main() {
    let args = Args::parse();

    let tmp = tempfile::tempdir().expect("scratch directory");
    let mut cfg = SimConfig::new(tmp.path().join("vault.dat"));
    cfg.hid = true;
    cfg.tcp_addr = args.tcp.clone();
    let sim = Sim::spawn(cfg).unwrap_or_else(|e| {
        eprintln!(
            "uhid_probe: cannot expose the virtual FIDO HID device: {e}\n\
             /dev/uhid needs the udev rule from packaging/linux/70-librepass.rules (`just udev-install`)."
        );
        std::process::exit(1);
    });
    eprintln!(
        "virtual FIDO HID device: {} (vault: {})",
        sim.hid_backend().unwrap_or("<none>"),
        sim.vault_path().display()
    );

    let deadline = Instant::now() + Duration::from_secs(args.seconds);
    let mut last = sim.state();
    while Instant::now() < deadline {
        if let Some(event) = sim.recv_event_timeout(Duration::from_millis(10)) {
            match event {
                SimEvent::Log(level, text) => eprintln!("[log {level:?}] {text}"),
                SimEvent::Status(status) => eprintln!(
                    "[status] {} credential(s) · PIN {} · {} retries",
                    status.cred_count,
                    if status.pin_set { "set" } else { "not set" },
                    status.pin_retries
                ),
                SimEvent::Ceremony(result) => eprintln!("[ceremony] {result:?}"),
            }
            continue;
        }
        let state = sim.state();
        if state != last {
            eprintln!("[screen] {}", state.summary());
            last = state.clone();
            match &state {
                ScreenState::Touch { .. } => {
                    sim.tap(if args.deny { Key::KStar } else { Key::KHash });
                }
                ScreenState::Pin { .. } => {
                    sim.type_keys(&args.pin);
                    sim.tap(Key::KHash);
                }
                _ => {}
            }
        }
    }
}
