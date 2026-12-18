//! LibreKey hardware companion backend (上位机).
//!
//! The sibling `librekey` repository holds nine firmwares across four board
//! families (CH32V203, ESP32 RISC-V BLE family, STM32F411 Black Pill and
//! RP2040 Pico). This crate provides the host-side pieces a desktop GUI needs
//! to manage those boards without shelling out to `just` **or to external
//! flashing tools**:
//!
//! * [`catalog`] — the nine firmware targets and how each one is flashed;
//! * [`tools`] — the flashing engines linked into this crate (`probe-rs`,
//!   `espflash`) and USB debug-probe discovery;
//! * [`artifacts`] — locating built firmware ELFs in the librekey checkout
//!   (`dist/librekey-*` packages first, then `target/<triple>/release`);
//! * [`flash`] — in-process flashing through `probe-rs` (CH32V203 / STM32F411 /
//!   RP2040) and `espflash` (ESP32 family), streaming progress lines;
//! * [`serial`] — enumerating serial ports and tailing a board console;
//! * [`ble_host`] — scanning/connecting the ESP32 BLE GATT link from the
//!   host's Bluetooth adapter (FIDO `0xFFFD`, CTAP2 over BLE `MSG` frames);
//! * [`diagnose`] — chip identity over the debug probe and USB enumeration;
//! * [`build`] — running the checkout's `cargo build` with streamed output;
//! * [`doctor`] — host environment self-check (toolchain, targets, checkout).
//!
//! Everything here is UI-independent and unit-tested; `librepass-desktop`
//! renders it as the “硬件设备” page.

pub mod artifacts;
pub mod ble;
pub mod ble_host;
pub mod build;
pub mod catalog;
pub mod diagnose;
pub mod doctor;
pub mod flash;
pub mod manage;
pub mod serial;
pub mod tools;

pub use artifacts::{Artifact, ArtifactSource, find_artifact, resolve_root};
pub use ble::{BleEvent, parse_ble_line, passkey_console_line};
pub use ble_host::{BleControl, BleDevice, BleHost, BleHostEvent, BleLinkInfo};
pub use build::{BuildEvent, BuildPlan, BuildSession};
pub use catalog::{BoardId, BoardSpec, FlashMethod, boards, find_board};
pub use diagnose::{DeviceInfo, UsbDevice, expected_usb, read_device_info, usb_devices};
pub use doctor::{DoctorItem, DoctorReport, DoctorState};
pub use flash::{FlashEvent, FlashSession, start};
pub use manage::{
    AuthenticatorInfo, BleCtapChannel, CtapChannel, CtapClient, CtapHidChannel, DeviceStatus,
    FidoDevice, ManageAction,
};
pub use serial::{PortInfo, SerialEvent, SerialSession, list_ports, open_monitor};
pub use tools::{EngineInfo, embedded_engines, list_debug_probes};

/// Serialise IOKit-backed USB/HID enumeration across the process.
///
/// On macOS `hidapi` (`hid_enumerate` / `HidApi::new`) and `serialport`
/// (`IOKit` port enumeration, also reached through `probe-rs` BlackMagic probe
/// discovery) must not run concurrently: overlapping IOKit enumeration raises
/// an Objective-C exception that aborts the process. Every enumeration entry
/// point in this crate takes this lock (never nested).
pub(crate) fn lock_hardware_enum() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Human-readable size (`560 KiB`, `1.8 MiB`).
pub fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{} KiB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

/// Coarse age label for an artifact timestamp.
pub fn format_age(age: std::time::Duration) -> String {
    let secs = age.as_secs();
    if secs < 60 {
        "刚刚".to_string()
    } else if secs < 3600 {
        format!("{} 分钟前", secs / 60)
    } else if secs < 86_400 {
        format!("{} 小时前", secs / 3600)
    } else {
        format!("{} 天前", secs / 86_400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_ages_are_human_readable() {
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(560 * 1024), "560 KiB");
        assert_eq!(format_size(2 * 1024 * 1024 + 512 * 1024), "2.5 MiB");
        assert_eq!(format_age(std::time::Duration::from_secs(5)), "刚刚");
        assert_eq!(format_age(std::time::Duration::from_secs(180)), "3 分钟前");
        assert_eq!(format_age(std::time::Duration::from_secs(7200)), "2 小时前");
        assert_eq!(
            format_age(std::time::Duration::from_secs(2 * 86_400)),
            "2 天前"
        );
    }
}
