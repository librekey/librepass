//! Bring-up diagnostics: chip identity through the debug probe and USB
//! enumeration of the board's runtime USB identity.
//!
//! Board firmware enumerates with pid.codes VIDs (`1209:0002` for the CH32V203 /
//! STM32F411 FIDO HID devices, `1209:0003` for RP2040) or the Espressif
//! USB Serial/JTAG controller (`303a:1001`); ESP32-C2 has no native USB and
//! talks through an external UART bridge.

use nusb::MaybeFuture;
use probe_rs::{CoreStatus, MemoryInterface, Session, SessionConfig};

use crate::catalog::{BoardId, FlashMethod, find_board};

/// One enumerated USB device matching a board's runtime identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbDevice {
    pub vid: u16,
    pub pid: u16,
    /// Product / manufacturer string reported by the device.
    pub label: String,
    pub serial: Option<String>,
}

/// USB identity the board's firmware enumerates as: `(vid, pid, kind)`.
///
/// `None` means the board has no native USB data device (ESP32-C2 uses UART0
/// through an external USB-UART bridge).
pub fn expected_usb(board: BoardId) -> Option<(u16, u16, &'static str)> {
    match board {
        BoardId::Ch32v203 | BoardId::Stm32f411 => Some((0x1209, 0x0002, "FIDO HID")),
        BoardId::Rp2040 => Some((0x1209, 0x0003, "FIDO HID")),
        BoardId::Esp32C3
        | BoardId::Esp32C5
        | BoardId::Esp32C6
        | BoardId::Esp32C61
        | BoardId::Esp32H2 => Some((0x303a, 0x1001, "USB Serial/JTAG")),
        BoardId::Esp32C2 => None,
    }
}

/// Enumerate USB devices that currently match the board's firmware identity.
pub fn usb_devices(board: BoardId) -> Vec<UsbDevice> {
    let Some((vid, pid, _)) = expected_usb(board) else {
        return Vec::new();
    };
    let _guard = crate::lock_hardware_enum();
    let Ok(devices) = nusb::list_devices().wait() else {
        return Vec::new();
    };
    devices
        .filter(|d| d.vendor_id() == vid && d.product_id() == pid)
        .map(|d| UsbDevice {
            vid,
            pid,
            label: d
                .product_string()
                .or_else(|| d.manufacturer_string())
                .unwrap_or("USB 设备")
                .to_string(),
            serial: d.serial_number().map(str::to_string),
        })
        .collect()
}

/// Identity read from the target over SWD/JTAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// probe-rs target name.
    pub target: String,
    /// Number of cores in the attached target.
    pub cores: usize,
    /// Primary core type (e.g. `Arm`, `Riscv`).
    pub core_type: String,
    /// Current core status (运行中 / 已暂停 / 睡眠 …).
    pub status: String,
    /// Factory UID when the chip exposes one at a known address.
    pub uid: Option<String>,
}

/// Address of the factory 96-bit unique ID for targets we know.
fn uid_base(chip: &str) -> Option<u64> {
    if chip.starts_with("STM32F411") {
        Some(0x1FFF_7A10)
    } else if chip.starts_with("CH32V203") {
        Some(0x1FFF_F7E8)
    } else {
        None
    }
}

fn read_uid(core: &mut probe_rs::Core<'_>, chip: &str) -> Option<String> {
    let base = uid_base(chip)?;
    let mut words = [0u32; 3];
    for (i, word) in words.iter_mut().enumerate() {
        *word = core.read_word_32(base + (i as u64) * 4).ok()?;
    }
    Some(format!(
        "{:08x}-{:08x}-{:08x}",
        words[0], words[1], words[2]
    ))
}

fn status_text(status: &CoreStatus) -> String {
    match status {
        CoreStatus::Running => "运行中".to_string(),
        CoreStatus::Halted(_) => "已暂停".to_string(),
        CoreStatus::Sleeping => "睡眠".to_string(),
        CoreStatus::LockedUp => "锁定（Lockup）".to_string(),
        _ => "未知".to_string(),
    }
}

/// Attach to the probe-rs target of a board and read basic identity.
///
/// ESP32 boards have no SWD/JTAG probe path here and return an explanatory
/// error pointing at the serial console.
pub fn read_device_info(board_id: BoardId) -> Result<DeviceInfo, String> {
    let board = find_board(board_id);
    let FlashMethod::ProbeRs { chip } = board.method else {
        return Err("ESP32 系列请通过串口控制台查看启动日志".to_string());
    };
    let mut session = Session::auto_attach(chip, SessionConfig::default())
        .map_err(|e| format!("连接调试探针失败（{chip}）：{e}"))?;
    let target = session.target().name.clone();
    let cores = session.list_cores();
    let core_type = cores
        .first()
        .map(|(_, t)| format!("{t:?}"))
        .unwrap_or_else(|| "—".to_string());
    let mut core = session
        .core(0)
        .map_err(|e| format!("访问目标内核失败：{e}"))?;
    let status = match core.status() {
        Ok(s) => status_text(&s),
        Err(e) => format!("未知（{e}）"),
    };
    let uid = read_uid(&mut core, chip);
    Ok(DeviceInfo {
        target,
        cores: cores.len(),
        core_type,
        status,
        uid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usb_identities_match_firmware_descriptors() {
        assert_eq!(
            expected_usb(BoardId::Ch32v203),
            Some((0x1209, 0x0002, "FIDO HID"))
        );
        assert_eq!(
            expected_usb(BoardId::Rp2040),
            Some((0x1209, 0x0003, "FIDO HID"))
        );
        assert_eq!(
            expected_usb(BoardId::Esp32C6),
            Some((0x303a, 0x1001, "USB Serial/JTAG"))
        );
        assert!(expected_usb(BoardId::Esp32C2).is_none());
    }

    #[test]
    fn uid_bases_are_known_per_family() {
        assert_eq!(uid_base("STM32F411CEUx"), Some(0x1FFF_7A10));
        assert_eq!(uid_base("CH32V203RBT6"), Some(0x1FFF_F7E8));
        assert_eq!(uid_base("RP2040"), None);
    }

    #[test]
    fn esp32_device_info_is_rejected_without_touching_probes() {
        let err = read_device_info(BoardId::Esp32C3).unwrap_err();
        assert!(err.contains("串口控制台"));
    }

    #[test]
    fn usb_device_lookup_for_c2_is_empty() {
        assert!(usb_devices(BoardId::Esp32C2).is_empty());
    }
}
