//! BLE pairing assistant helpers for the ESP32 LibreKey boards.
//!
//! ESP32 boards expose CTAPHID over BLE GATT (`0xFFFD`) and pair with the
//! OS Bluetooth stack using LE Secure Connections **Passkey Entry**
//! (KeyboardOnly): the host OS shows a 6-digit code, the user types it into
//! the board's USB serial console. Advertising is off by default; pressing
//! BOOT opens a 60-second discovery window. Everything here is pure parsing /
//! validation plus the console text the firmware understands, so the GUI can
//! drive the workflow from the serial log without pulling in an OS Bluetooth
//! stack.

use crate::catalog::BoardId;

/// How long the BOOT-key discovery window stays open, in seconds.
pub const DISCOVERY_WINDOW_SECS: u64 = 60;
/// Length of the BLE Passkey Entry code.
pub const PASSKEY_LEN: usize = 6;

/// BLE advertising name for each ESP32 board, as advertised by the firmware.
pub fn ble_device_name(id: BoardId) -> Option<&'static str> {
    match id {
        BoardId::Esp32C2 => Some("LibreKey-C2"),
        BoardId::Esp32C3 => Some("LibreKey-C3"),
        BoardId::Esp32C5 => Some("LibreKey-C5"),
        BoardId::Esp32C6 => Some("LibreKey-C6"),
        BoardId::Esp32C61 => Some("LibreKey-C61"),
        BoardId::Esp32H2 => Some("LibreKey-H2"),
        _ => None,
    }
}

/// Whether a board speaks CTAPHID over BLE only (ESP32 family).
pub fn is_ble_board(id: BoardId) -> bool {
    ble_device_name(id).is_some()
}

/// Validate a 6-digit Passkey Entry code before sending it to the console.
pub fn validate_passkey(code: &str) -> Result<(), String> {
    if code.len() != PASSKEY_LEN || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err("配对码必须是 6 位数字".to_string());
    }
    Ok(())
}

/// Console line (CR-terminated) that submits a Passkey Entry code.
pub fn passkey_console_line(code: &str) -> Result<String, String> {
    validate_passkey(code)?;
    Ok(format!("{code}\r"))
}

/// A BLE event observed on the LibreKey serial console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BleEvent {
    /// BOOT opened the 60 s discovery window.
    DiscoveryOpen,
    /// Controller started BLE advertising.
    Advertising,
    /// Controller stopped BLE advertising.
    AdvertisingStopped,
    /// Firmware asks for the 6-digit Passkey Entry code (or retry).
    PasskeyPrompt,
    /// No code was entered within the timeout.
    PasskeyTimeout,
    /// The user cancelled passkey entry on the board.
    PasskeyCancelled,
    /// The host connected while still pairing.
    HostConnectedPairing,
    /// The host connected with a bonded, encrypted link.
    HostConnectedBonded,
    /// The link dropped.
    Disconnected,
    /// Pairing succeeded; the host is bonded.
    PairingComplete,
    /// Pairing failed (wrong code or protocol error).
    PairingFailed,
    /// Authenticator reset cleared BLE bonds.
    BondsCleared,
}

impl BleEvent {
    /// Short Chinese label for the pairing timeline.
    pub fn label(self) -> &'static str {
        match self {
            BleEvent::DiscoveryOpen => "发现窗口已打开（60 秒）",
            BleEvent::Advertising => "BLE 广播中",
            BleEvent::AdvertisingStopped => "BLE 广播已停止",
            BleEvent::PasskeyPrompt => "等待输入 6 位配对码",
            BleEvent::PasskeyTimeout => "配对码输入超时",
            BleEvent::PasskeyCancelled => "配对码输入已取消",
            BleEvent::HostConnectedPairing => "主机已连接，正在配对",
            BleEvent::HostConnectedBonded => "主机已连接（已绑定加密）",
            BleEvent::Disconnected => "BLE 连接已断开",
            BleEvent::PairingComplete => "BLE 配对完成",
            BleEvent::PairingFailed => "BLE 配对失败",
            BleEvent::BondsCleared => "认证器已重置，BLE 绑定已清除",
        }
    }
}

/// Parse one serial console line into a BLE event, if it carries one.
pub fn parse_ble_line(line: &str) -> Option<BleEvent> {
    let idx = line.find("LibreKey: ")?;
    let msg = line[idx + "LibreKey: ".len()..].trim_end();
    if msg.starts_with("discovery window open") {
        Some(BleEvent::DiscoveryOpen)
    } else if msg.starts_with("BLE advertising stopped") {
        Some(BleEvent::AdvertisingStopped)
    } else if msg.starts_with("BLE advertising") {
        Some(BleEvent::Advertising)
    } else if msg.starts_with("enter 6-digit pairing passkey") || msg.starts_with("enter 6 digits")
    {
        Some(BleEvent::PasskeyPrompt)
    } else if msg.starts_with("passkey entry timed out") {
        Some(BleEvent::PasskeyTimeout)
    } else if msg.starts_with("passkey entry cancelled") {
        Some(BleEvent::PasskeyCancelled)
    } else if msg.starts_with("BLE host connected (bonded") {
        Some(BleEvent::HostConnectedBonded)
    } else if msg.starts_with("BLE host connected (pairing") {
        Some(BleEvent::HostConnectedPairing)
    } else if msg.starts_with("BLE disconnected") {
        Some(BleEvent::Disconnected)
    } else if msg.starts_with("BLE pairing complete") {
        Some(BleEvent::PairingComplete)
    } else if msg.starts_with("BLE pairing failed") {
        Some(BleEvent::PairingFailed)
    } else if msg.starts_with("authenticator reset, BLE bonds cleared") {
        Some(BleEvent::BondsCleared)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esp32_boards_map_to_advertised_names() {
        assert_eq!(ble_device_name(BoardId::Esp32C2), Some("LibreKey-C2"));
        assert_eq!(ble_device_name(BoardId::Esp32H2), Some("LibreKey-H2"));
        assert_eq!(ble_device_name(BoardId::Rp2040), None);
        assert!(is_ble_board(BoardId::Esp32C61));
        assert!(!is_ble_board(BoardId::Stm32f411));
    }

    #[test]
    fn passkey_validation_requires_six_digits() {
        assert!(validate_passkey("123456").is_ok());
        assert!(validate_passkey("12345").is_err());
        assert!(validate_passkey("1234567").is_err());
        assert!(validate_passkey("12345a").is_err());
        assert_eq!(passkey_console_line("654321").unwrap(), "654321\r");
    }

    #[test]
    fn console_lines_map_to_pairing_events() {
        let cases = [
            (
                "LibreKey: discovery window open for 60 s",
                BleEvent::DiscoveryOpen,
            ),
            ("LibreKey: BLE advertising", BleEvent::Advertising),
            (
                "LibreKey: BLE advertising stopped",
                BleEvent::AdvertisingStopped,
            ),
            (
                "LibreKey: enter 6-digit pairing passkey: ",
                BleEvent::PasskeyPrompt,
            ),
            ("LibreKey: enter 6 digits: ", BleEvent::PasskeyPrompt),
            (
                "LibreKey: passkey entry timed out",
                BleEvent::PasskeyTimeout,
            ),
            (
                "LibreKey: passkey entry cancelled",
                BleEvent::PasskeyCancelled,
            ),
            (
                "LibreKey: BLE host connected (pairing...)",
                BleEvent::HostConnectedPairing,
            ),
            (
                "LibreKey: BLE host connected (bonded, encrypted)",
                BleEvent::HostConnectedBonded,
            ),
            ("LibreKey: BLE disconnected", BleEvent::Disconnected),
            ("LibreKey: BLE pairing complete", BleEvent::PairingComplete),
            ("LibreKey: BLE pairing failed", BleEvent::PairingFailed),
            (
                "LibreKey: authenticator reset, BLE bonds cleared",
                BleEvent::BondsCleared,
            ),
        ];
        for (line, expected) in cases {
            assert_eq!(parse_ble_line(line), Some(expected), "line: {line}");
        }
        assert_eq!(parse_ble_line("I (123) LibreKey: boot ok"), None);
    }
}
