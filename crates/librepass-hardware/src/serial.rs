//! Serial port enumeration and a line-oriented console session.
//!
//! ESP32 LibreKey boards log their bring-up banner, BOOT discovery window and
//! BLE Passkey Entry code on the serial console (USB Serial/JTAG on C3/C5/C6/
//! C61/H2, UART0 on C2). The monitor opens a port at a chosen baud rate and
//! forwards complete lines (`\n` or `\r` terminated) to the GUI.

use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// One enumerated serial port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortInfo {
    /// OS device name passed to `serialport` / `espflash --port` / `wlink`.
    pub name: String,
    /// Display label (device + USB identity when known).
    pub label: String,
    /// Whether the port is on the USB bus.
    pub is_usb: bool,
}

/// List serial ports, USB devices first, then by name.
pub fn list_ports() -> Vec<PortInfo> {
    let _guard = crate::lock_hardware_enum();
    let mut ports: Vec<PortInfo> = match serialport::available_ports() {
        Ok(list) => list.iter().map(port_info_from).collect(),
        Err(_) => Vec::new(),
    };
    ports.sort_by(|a, b| b.is_usb.cmp(&a.is_usb).then_with(|| a.name.cmp(&b.name)));
    ports
}

fn port_info_from(info: &serialport::SerialPortInfo) -> PortInfo {
    let (is_usb, vid, pid, product, manufacturer) = match &info.port_type {
        serialport::SerialPortType::UsbPort(usb) => (
            true,
            Some(usb.vid),
            Some(usb.pid),
            usb.product.as_deref(),
            usb.manufacturer.as_deref(),
        ),
        _ => (false, None, None, None, None),
    };
    PortInfo {
        label: format_port_label(&info.port_name, is_usb, vid, pid, product, manufacturer),
        name: info.port_name.clone(),
        is_usb,
    }
}

/// Pure label builder (split out so it is unit-testable).
pub fn format_port_label(
    name: &str,
    is_usb: bool,
    vid: Option<u16>,
    pid: Option<u16>,
    product: Option<&str>,
    manufacturer: Option<&str>,
) -> String {
    if !is_usb {
        return name.to_string();
    }
    let mut parts = vec![name.to_string()];
    if let (Some(vid), Some(pid)) = (vid, pid) {
        parts.push(format!("{vid:04x}:{pid:04x}"));
    }
    if let Some(product) = product.filter(|p| !p.is_empty()) {
        parts.push(product.to_string());
    } else if let Some(manufacturer) = manufacturer.filter(|m| !m.is_empty()) {
        parts.push(manufacturer.to_string());
    }
    parts.join(" · ")
}

/// Events from a running serial monitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SerialEvent {
    /// One complete console line.
    Line(String),
    /// The port closed or errored (the session ends after this).
    Closed(String),
}

/// An open serial console on a background thread.
pub struct SerialSession {
    rx: Receiver<SerialEvent>,
    stop: Arc<AtomicBool>,
    writer: Arc<Mutex<Box<dyn serialport::SerialPort>>>,
}

impl SerialSession {
    /// Non-blocking receive of the next console event.
    pub fn try_recv(&self) -> Option<SerialEvent> {
        self.rx.try_recv().ok()
    }

    /// Write raw bytes to the port (e.g. a BLE passkey line). The reader
    /// thread keeps running; writes are serialised by an internal mutex.
    pub fn write(&self, data: &[u8]) -> Result<(), String> {
        let mut port = self
            .writer
            .lock()
            .map_err(|_| "串口写入锁已失效".to_string())?;
        port.write_all(data)
            .and_then(|()| port.flush())
            .map_err(|e| format!("串口写入失败：{e}"))
    }

    /// Ask the reader thread to stop (it exits within one read timeout).
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for SerialSession {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Open a serial port and start streaming console lines.
pub fn open_monitor(port: &str, baud: u32) -> Result<SerialSession, String> {
    let serial = serialport::new(port, baud)
        .timeout(Duration::from_millis(100))
        .open()
        .map_err(|e| format!("无法打开串口 {port}：{e}"))?;
    let writer = serial
        .try_clone()
        .map_err(|e| format!("无法克隆串口 {port} 用于写入：{e}"))?;
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        thread::spawn(move || monitor_loop(serial, baud, &tx, &stop));
    }
    Ok(SerialSession {
        rx,
        stop,
        writer: Arc::new(Mutex::new(writer)),
    })
}

fn monitor_loop(
    mut port: Box<dyn serialport::SerialPort>,
    baud: u32,
    tx: &Sender<SerialEvent>,
    stop: &AtomicBool,
) {
    let mut buf = [0u8; 512];
    let mut pending: Vec<u8> = Vec::new();
    while !stop.load(Ordering::SeqCst) {
        match port.read(&mut buf) {
            Ok(0) => thread::sleep(Duration::from_millis(10)),
            Ok(n) => {
                for &byte in &buf[..n] {
                    if byte == b'\n' || byte == b'\r' {
                        emit_pending(&mut pending, tx);
                    } else if pending.len() < 4096 {
                        pending.push(byte);
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::TimedOut => continue,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                emit_pending(&mut pending, tx);
                let _ = tx.send(SerialEvent::Closed(format!("{baud} baud 读取结束：{e}")));
                return;
            }
        }
    }
    emit_pending(&mut pending, tx);
}

fn emit_pending(pending: &mut Vec<u8>, tx: &Sender<SerialEvent>) {
    if pending.is_empty() {
        return;
    }
    let line = String::from_utf8_lossy(pending)
        .trim_end_matches('\r')
        .to_string();
    pending.clear();
    if !line.trim().is_empty() {
        let _ = tx.send(SerialEvent::Line(line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usb_labels_include_vid_pid_and_product() {
        let label = format_port_label(
            "/dev/cu.usbmodem1101",
            true,
            Some(0x303a),
            Some(0x1001),
            Some("USB JTAG/serial debug unit"),
            Some("Espressif"),
        );
        assert_eq!(
            label,
            "/dev/cu.usbmodem1101 · 303a:1001 · USB JTAG/serial debug unit"
        );
        let fallback = format_port_label(
            "COM4",
            true,
            Some(0x1a86),
            Some(0x7523),
            None,
            Some("wch.cn"),
        );
        assert_eq!(fallback, "COM4 · 1a86:7523 · wch.cn");
    }

    #[test]
    fn non_usb_ports_keep_plain_names() {
        assert_eq!(
            format_port_label(
                "/dev/cu.Bluetooth-Incoming-Port",
                false,
                None,
                None,
                None,
                None
            ),
            "/dev/cu.Bluetooth-Incoming-Port"
        );
    }

    #[test]
    fn listing_ports_never_panics() {
        let ports = list_ports();
        // USB ports must be sorted before non-USB ones.
        let first_non_usb = ports.iter().position(|p| !p.is_usb);
        if let Some(idx) = first_non_usb {
            assert!(ports[idx..].iter().all(|p| !p.is_usb));
        }
    }

    #[test]
    fn opening_a_missing_port_is_an_error() {
        let err = match open_monitor("/dev/definitely-not-a-serial-port", 115_200) {
            Ok(_) => panic!("unexpectedly opened a missing port"),
            Err(e) => e,
        };
        assert!(err.contains("无法打开串口"));
    }
}
