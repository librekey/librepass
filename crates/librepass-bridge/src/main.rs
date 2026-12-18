//! `librepass-bridge` — Chrome native-messaging host for LibrePass WebAuthn.
//!
//! Spawned by Chrome/Edge via native messaging (stdin/stdout framed JSON), or
//! run with `--check` to probe the selected transport from a terminal.
//!
//! Transport selection (route 1 / route 2):
//!
//! * `auto` (default) — use the CTAPHID-over-TCP bridge when something is
//!   listening at `--upstream`, otherwise talk to a BLE LibreKey board
//!   directly (scan + connect + Just Works pairing + FIDO `MSG` frames);
//! * `tcp` — only the TCP bridge;
//! * `ble` — only direct BLE.

use std::io::{self, BufReader, BufWriter};

use serde_json::json;

use librepass_bridge::{Bridge, DEFAULT_BLE_SCAN_SECS, DEFAULT_UPSTREAM, Transport, serve_native};

fn usage() -> &'static str {
    "librepass-bridge — Chrome native-messaging bridge for LibrePass WebAuthn\n\
     \n\
     Options:\n\
       --upstream HOST:PORT   CTAPHID-over-TCP address (default: LIBREPASS_TCP_ADDR or 127.0.0.1:3210)\n\
       --transport MODE       auto | tcp | ble (default: LIBREPASS_BRIDGE_TRANSPORT or auto)\n\
                              auto = TCP bridge when reachable, otherwise direct BLE LibreKey\n\
       --ble                  Shorthand for --transport ble (direct BLE LibreKey, no TCP daemon)\n\
       --tcp                  Shorthand for --transport tcp\n\
       --ble-name FILTER      Only connect to a BLE device whose name/id/address contains FILTER\n\
                              (default: LIBREPASS_BLE_NAME; otherwise the first LibreKey-* / FIDO board)\n\
       --ble-scan-secs N      BLE discovery scan window in seconds (default: LIBREPASS_BLE_SCAN_SECS or 8)\n\
       --check                Probe the selected transport, print the status JSON, then exit\n\
       -h, --help             Show this help\n\
     \n\
     Without --check the process speaks Chrome native messaging on stdin/stdout.\n\
     BLE pairing is Just Works on current firmware: no passkey/PIN entry is needed;\n\
     press BOOT on the board to open its 60 s discovery window before connecting."
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.trim().is_empty())
}

fn main() {
    let mut upstream =
        env_nonempty("LIBREPASS_TCP_ADDR").unwrap_or_else(|| DEFAULT_UPSTREAM.to_string());
    let mut transport = match env_nonempty("LIBREPASS_BRIDGE_TRANSPORT") {
        Some(value) => match Transport::parse(&value) {
            Some(t) => t,
            None => {
                eprintln!(
                    "error: invalid LIBREPASS_BRIDGE_TRANSPORT {value:?} (expected auto|tcp|ble)"
                );
                std::process::exit(2);
            }
        },
        None => Transport::Auto,
    };
    let mut ble_name = env_nonempty("LIBREPASS_BLE_NAME");
    let mut ble_scan_secs = match env_nonempty("LIBREPASS_BLE_SCAN_SECS") {
        Some(value) => match value.trim().parse::<u64>() {
            Ok(n) if n >= 1 => n,
            _ => {
                eprintln!("error: invalid LIBREPASS_BLE_SCAN_SECS {value:?}");
                std::process::exit(2);
            }
        },
        None => DEFAULT_BLE_SCAN_SECS,
    };
    let mut check = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--upstream" => match args.next() {
                Some(value) => upstream = value,
                None => {
                    eprintln!("error: --upstream requires HOST:PORT");
                    std::process::exit(2);
                }
            },
            "--transport" => match args.next().as_deref().and_then(Transport::parse) {
                Some(value) => transport = value,
                None => {
                    eprintln!("error: --transport requires auto, tcp or ble");
                    std::process::exit(2);
                }
            },
            "--ble" => transport = Transport::Ble,
            "--tcp" => transport = Transport::Tcp,
            "--ble-name" => match args.next() {
                Some(value) => ble_name = Some(value),
                None => {
                    eprintln!("error: --ble-name requires a device name filter");
                    std::process::exit(2);
                }
            },
            "--ble-scan-secs" => match args.next().as_deref().map(str::trim).map(str::parse::<u64>)
            {
                Some(Ok(n)) if n >= 1 => ble_scan_secs = n,
                _ => {
                    eprintln!("error: --ble-scan-secs requires a positive integer");
                    std::process::exit(2);
                }
            },
            "--check" => check = true,
            "-h" | "--help" => {
                println!("{}", usage());
                return;
            }
            other => {
                eprintln!("error: unknown argument {other:?}\n\n{}", usage());
                std::process::exit(2);
            }
        }
    }

    let bridge = Bridge::with_transport(upstream, transport, ble_name, ble_scan_secs);

    if check {
        let response = bridge.handle(&json!({"id": 1, "op": "status"}));
        println!(
            "{}",
            serde_json::to_string_pretty(&response).unwrap_or_else(|_| response.to_string())
        );
        if response.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            std::process::exit(1);
        }
        return;
    }

    eprintln!(
        "librepass-bridge: native messaging host started (transport {}; upstream tcp://{})",
        bridge.transport().label(),
        bridge.upstream()
    );
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    if let Err(error) = serve_native(&bridge, &mut reader, &mut writer) {
        eprintln!("librepass-bridge: native messaging loop ended: {error}");
        std::process::exit(1);
    }
}
