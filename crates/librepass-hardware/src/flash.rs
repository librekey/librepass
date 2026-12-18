//! In-process firmware flashing via the `probe-rs` and `espflash` crates.
//!
//! No external CLI tools are spawned: a background thread opens the debug
//! probe (`probe-rs`) or serial port (`espflash`) directly and streams
//! human-readable progress lines to the GUI through [`FlashEvent`].
//!
//! * CH32V203 / STM32F411 / RP2040 → `probe-rs` session (`auto_attach` by
//!   built-in target name → `download_file_with_options` with the ELF loader →
//!   core reset). WCH-Link, ST-Link, CMSIS-DAP and J-Link probes are driven
//!   by probe-rs itself (pure-Rust `nusb`, no libusb/vendor tool needed).
//! * ESP32-C2/C3/C5/C6/C61/H2 → `espflash` owns the serial port, builds the
//!   ESP-IDF application image with the board's partition table and writes it
//!   through the ROM/stub loader, verifying and resetting afterwards.
//!
//! Cancellation is cooperative: the probe-rs / espflash calls are synchronous
//! and cannot be interrupted mid-write, so the cancel flag is honoured between
//! phases (before download, before reset, after the write loop).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use espflash::connection::{Connection, ResetAfterOperation, ResetBeforeOperation};
use espflash::flasher::{FlashData, FlashSettings, FlashSize, Flasher};
use espflash::image_format::ImageFormat;
use espflash::image_format::idf::IdfBootloaderFormat;
use espflash::target::{Chip, ProgressCallbacks};
use probe_rs::Session;
use probe_rs::SessionConfig;
use probe_rs::flashing::{
    self, DownloadOptions, ElfLoader, ElfOptions, FlashProgress, ProgressEvent, ProgressOperation,
};

use crate::catalog::{BoardId, BoardSpec, FlashMethod, find_board};

/// Events streamed from a running flash session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlashEvent {
    /// A phase is about to start.
    Step {
        index: usize,
        total: usize,
        display: String,
    },
    /// One progress / log line.
    Line(String),
    /// The whole job finished (once, always last).
    Finished(Result<(), String>),
}

/// A running flash job on a background thread.
pub struct FlashSession {
    rx: Receiver<FlashEvent>,
    cancel: Arc<AtomicBool>,
}

impl FlashSession {
    /// Non-blocking receive of the next event.
    pub fn try_recv(&self) -> Option<FlashEvent> {
        self.rx.try_recv().ok()
    }

    /// Ask the worker to stop at the next safe point.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

impl Drop for FlashSession {
    fn drop(&mut self) {
        // A dropped session must not leave a background flash running once
        // the view is gone; the flag is checked between phases.
        self.cancel();
    }
}

/// Flatten an error and its `source()` chain into one line, so errors that
/// espflash reports with a coarse top-level message (for example
/// "The bootloader returned an error") keep the actionable cause visible.
/// Add an actionable hint for the two transport errors seen most often on
/// flaky USB cables / hubs: corrupted packets and stalled transfers.
fn usb_link_hint(message: String) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("invalid crc")
        || lower.contains("timeout")
        || lower.contains("connection lost")
        || lower.contains("device not found")
    {
        return format!("{message}（USB 串口链路不稳定：请更换数据线或直连电脑 USB 口后重试）");
    }
    message
}

fn describe_error(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut cur = err.source();
    while let Some(cause) = cur {
        let text = cause.to_string();
        if !out.contains(&text) {
            out.push_str(&format!("：{text}"));
        }
        cur = cause.source();
    }
    out
}

/// Human label for a probe-rs progress operation.
pub fn op_label(op: ProgressOperation) -> &'static str {
    match op {
        ProgressOperation::Fill => "回填",
        ProgressOperation::Erase => "擦除",
        ProgressOperation::Program => "写入",
        ProgressOperation::Verify => "校验",
    }
}

/// Short label of the embedded engine used for a board.
pub fn engine_label(board: &BoardSpec) -> &'static str {
    match board.method {
        FlashMethod::ProbeRs { .. } => "probe-rs（内置）",
        FlashMethod::EspFlash { .. } => "espflash（内置）",
    }
}

/// Map a catalog chip string to espflash's `Chip`.
pub fn esp_chip(chip: &str) -> Option<Chip> {
    Some(match chip {
        "esp32c2" => Chip::Esp32c2,
        "esp32c3" => Chip::Esp32c3,
        "esp32c5" => Chip::Esp32c5,
        "esp32c6" => Chip::Esp32c6,
        "esp32c61" => Chip::Esp32c61,
        "esp32h2" => Chip::Esp32h2,
        _ => return None,
    })
}

/// Check the inputs needed before touching hardware.
pub fn validate(
    board: &BoardSpec,
    elf: &Path,
    root: &Path,
    port: Option<&str>,
) -> Result<(), String> {
    if !elf.is_file() {
        return Err(format!(
            "固件文件不存在：{}（请先在 librekey 中构建 {}）",
            elf.display(),
            board.package
        ));
    }
    if let FlashMethod::EspFlash {
        chip,
        partition_table,
    } = board.method
    {
        let table = root.join(partition_table);
        if !table.is_file() {
            return Err(format!(
                "分区表不存在：{}（请确认 LibreKey 工程路径）",
                table.display()
            ));
        }
        if port.is_none_or(str::is_empty) {
            return Err(format!(
                "烧录 {chip} 需要选择串口（USB Serial/JTAG，或 C2 的 UART 端口）"
            ));
        }
    }
    Ok(())
}

/// Start flashing a board's ELF on a background thread.
pub fn start(board: BoardId, elf: PathBuf, root: PathBuf, port: Option<String>) -> FlashSession {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let cancel = cancel.clone();
        thread::spawn(move || {
            let result = run(board, &elf, &root, port.as_deref(), &tx, &cancel);
            let _ = tx.send(FlashEvent::Finished(result));
        });
    }
    FlashSession { rx, cancel }
}

fn run(
    board_id: BoardId,
    elf: &Path,
    root: &Path,
    port: Option<&str>,
    tx: &Sender<FlashEvent>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let board = find_board(board_id);
    validate(board, elf, root, port)?;
    match board.method {
        FlashMethod::ProbeRs { chip } => run_probe_rs(board, chip, elf, tx, cancel),
        FlashMethod::EspFlash {
            chip,
            partition_table,
        } => run_espflash(
            board,
            chip,
            &root.join(partition_table),
            elf,
            port.unwrap_or_default(),
            tx,
            cancel,
        ),
    }
}

fn run_probe_rs(
    board: &BoardSpec,
    chip: &str,
    elf: &Path,
    tx: &Sender<FlashEvent>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    const TOTAL: usize = 2;
    let _ = tx.send(FlashEvent::Step {
        index: 0,
        total: TOTAL,
        display: format!("内置 probe-rs · 烧录 {} → {chip}", board.name),
    });
    let mut session = Session::auto_attach(chip, SessionConfig::default())
        .map_err(|e| format!("连接调试探针失败（{chip}）：{e}"))?;
    let _ = tx.send(FlashEvent::Line(format!(
        "已连接调试探针并识别目标芯片 {chip}"
    )));
    if cancel.load(Ordering::SeqCst) {
        return Err("已取消烧录".to_string());
    }

    let mut options = DownloadOptions::default();
    options.verify = true;
    let progress_tx = tx.clone();
    let mut total_size: u64 = 0;
    let mut last_at = Instant::now();
    options.progress = FlashProgress::new(move |event| match event {
        ProgressEvent::AddProgressBar { operation, total } => {
            if matches!(operation, ProgressOperation::Program) {
                total_size = total.unwrap_or(0);
            }
        }
        ProgressEvent::Started(op) => {
            let _ = progress_tx.send(FlashEvent::Line(format!("开始{}…", op_label(op))));
            last_at = Instant::now();
        }
        ProgressEvent::Progress {
            operation, size, ..
        } => {
            let done = total_size > 0 && size >= total_size;
            if last_at.elapsed() >= Duration::from_millis(250) || done {
                last_at = Instant::now();
                let pct = if total_size > 0 {
                    format!(" · {}%", (size * 100 / total_size).min(100))
                } else {
                    String::new()
                };
                let _ = progress_tx.send(FlashEvent::Line(format!(
                    "  {} {} KiB{pct}",
                    op_label(operation),
                    size / 1024
                )));
            }
        }
        ProgressEvent::Finished(op) => {
            let _ = progress_tx.send(FlashEvent::Line(format!("✓ {}完成", op_label(op))));
        }
        ProgressEvent::Failed(op) => {
            let _ = progress_tx.send(FlashEvent::Line(format!("✗ {}失败", op_label(op))));
        }
        ProgressEvent::DiagnosticMessage { message } => {
            let _ = progress_tx.send(FlashEvent::Line(message));
        }
        _ => {}
    });

    flashing::download_file_with_options(
        &mut session,
        elf,
        ElfLoader(ElfOptions::default()),
        options,
    )
    .map_err(|e| format!("烧录失败：{e}"))?;

    if cancel.load(Ordering::SeqCst) {
        return Err("已取消烧录".to_string());
    }
    let _ = tx.send(FlashEvent::Step {
        index: 1,
        total: TOTAL,
        display: format!("复位目标 {chip}"),
    });
    session
        .core(0)
        .map_err(|e| format!("复位失败：{e}"))?
        .reset()
        .map_err(|e| format!("复位失败：{e}"))?;
    let _ = tx.send(FlashEvent::Line("目标已复位并运行".to_string()));
    Ok(())
}

fn run_espflash(
    board: &BoardSpec,
    chip: &str,
    partition_table: &Path,
    elf: &Path,
    port: &str,
    tx: &Sender<FlashEvent>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let chip_enum = esp_chip(chip).ok_or_else(|| format!("不支持的 ESP32 芯片：{chip}"))?;
    let _ = tx.send(FlashEvent::Step {
        index: 0,
        total: 1,
        display: format!("内置 espflash · 烧录 {} → {chip}（{port}）", board.name),
    });
    let serial = serialport::new(port, 115_200)
        .flow_control(serialport::FlowControl::None)
        .open_native()
        .map_err(|e| format!("无法打开串口 {port}：{e}"))?;
    let connection = Connection::new(
        serial,
        usb_port_info(port),
        ResetAfterOperation::HardReset,
        ResetBeforeOperation::DefaultReset,
        115_200,
    );
    // Prefer the flash stub (faster, full flash commands), but some USB-UART
    // bridges (e.g. CH343 `1a86:55d3`) corrupt the stub upload (`MemData`
    // InvalidCrc). `try_connect` hands the connection back on failure so we
    // can retry without the stub in the same port session.
    let mut flasher = match Flasher::try_connect(
        connection,
        true,
        true,
        false,
        Some(chip_enum),
        Some(115_200),
    ) {
        Ok(flasher) => flasher,
        Err(boxed) => {
            let (first_err, connection) = *boxed;
            let detail = describe_error(&first_err);
            let _ = tx.send(FlashEvent::Line(format!(
                "加载烧录 stub 失败（{detail}），改用 ROM 直接烧录重试"
            )));
            if cancel.load(Ordering::SeqCst) {
                return Err("已取消烧录".to_string());
            }
            Flasher::connect(
                connection,
                false,
                true,
                false,
                Some(chip_enum),
                Some(115_200),
            )
            .map_err(|e| {
                usb_link_hint(format!(
                    "连接 {chip} 失败（请确认端口与芯片型号）：{}",
                    describe_error(&e)
                ))
            })?
        }
    };
    let detected = flasher.chip();
    let _ = tx.send(FlashEvent::Line(format!(
        "已连接 {port}，检测到芯片 {detected}"
    )));
    if cancel.load(Ordering::SeqCst) {
        return Err("已取消烧录".to_string());
    }

    let xtal = detected
        .xtal_frequency(flasher.connection())
        .map_err(|e| format!("读取晶振频率失败：{}", describe_error(&e)))?;
    let elf_data = fs::read(elf).map_err(|e| format!("读取固件失败：{e}"))?;
    let flash_data = FlashData::new(
        FlashSettings::new(None, Some(FlashSize::default()), None),
        0,
        None,
        detected,
        xtal,
    );
    let idf = IdfBootloaderFormat::new(
        &elf_data,
        &flash_data,
        Some(partition_table),
        None,
        None,
        None,
    )
    .map_err(|e| format!("构建 ESP-IDF 镜像失败：{}", describe_error(&e)))?;
    let mut progress = ChannelProgress {
        tx,
        total: 0,
        last_sent: 0,
    };
    flasher
        .load_image_to_flash(&mut progress, ImageFormat::EspIdf(idf))
        .map_err(|e| usb_link_hint(format!("烧录失败：{}", describe_error(&e))))?;
    if cancel.load(Ordering::SeqCst) {
        return Err("已取消烧录".to_string());
    }
    let _ = tx.send(FlashEvent::Line(format!("{chip} 烧录完成并已复位")));
    Ok(())
}

/// `UsbPortInfo` for the selected port (zeroed when the port is not USB).
fn usb_port_info(port_name: &str) -> serialport::UsbPortInfo {
    use serialport::SerialPortType;
    let fallback = serialport::UsbPortInfo {
        vid: 0,
        pid: 0,
        serial_number: None,
        manufacturer: None,
        product: None,
        // Enabled through espflash's serialport feature set.
        interface: None,
    };
    let Ok(ports) = ({
        let _guard = crate::lock_hardware_enum();
        serialport::available_ports()
    }) else {
        return fallback;
    };
    for port in ports {
        if port.port_name == port_name
            && let SerialPortType::UsbPort(info) = port.port_type
        {
            return info;
        }
    }
    fallback
}

/// Forwards espflash's byte-level progress callbacks to `FlashEvent::Line`
/// at ~10% granularity.
struct ChannelProgress<'a> {
    tx: &'a Sender<FlashEvent>,
    total: usize,
    last_sent: usize,
}

impl ProgressCallbacks for ChannelProgress<'_> {
    fn init(&mut self, addr: u32, total: usize) {
        self.total = total;
        self.last_sent = 0;
        let _ = self.tx.send(FlashEvent::Line(format!(
            "写入 0x{addr:08x} · {} KiB",
            total / 1024
        )));
    }

    fn update(&mut self, current: usize) {
        let step = (self.total / 10).max(16 * 1024);
        if current >= self.total || current >= self.last_sent + step {
            self.last_sent = current;
            let pct = if self.total > 0 {
                (current * 100 / self.total).min(100)
            } else {
                0
            };
            let _ = self.tx.send(FlashEvent::Line(format!(
                "  {pct}% · {} KiB",
                current / 1024
            )));
        }
    }

    fn verifying(&mut self) {
        let _ = self.tx.send(FlashEvent::Line("校验写入内容…".to_string()));
    }

    fn finish(&mut self, skipped: bool) {
        let text = if skipped {
            "✓ 校验一致，跳过写入"
        } else {
            "✓ 写入并校验完成"
        };
        let _ = self.tx.send(FlashEvent::Line(text.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::find_board;

    #[test]
    fn every_catalog_esp_chip_maps_to_espflash() {
        for board in crate::catalog::boards() {
            if let FlashMethod::EspFlash { chip, .. } = board.method {
                let mapped = esp_chip(chip).unwrap_or_else(|| panic!("unmapped chip {chip}"));
                assert_eq!(mapped.to_string().to_lowercase(), chip);
            }
        }
        assert!(esp_chip("esp32s3").is_none());
    }

    #[test]
    fn probe_rs_chips_are_known_to_catalog() {
        for board in crate::catalog::boards() {
            if let FlashMethod::ProbeRs { chip } = board.method {
                assert!(!chip.is_empty());
            }
        }
    }

    #[test]
    fn validate_reports_missing_artifact_partition_table_and_port() {
        let tmp = tempfile::tempdir().unwrap();
        let esp = find_board(BoardId::Esp32C3);
        assert!(validate(esp, &tmp.path().join("nope.elf"), tmp.path(), Some("p")).is_err());
        let elf = tmp.path().join(esp.elf_name);
        fs::write(&elf, b"elf").unwrap();
        // Missing partition table.
        let err = validate(esp, &elf, tmp.path(), Some("p")).unwrap_err();
        assert!(err.contains("分区表不存在"));
        // Present partition table, missing port.
        let table = tmp.path().join("firmware/esp32/partitions.csv");
        fs::create_dir_all(table.parent().unwrap()).unwrap();
        fs::write(&table, b"nvs,data,nvs,0x9000,16K").unwrap();
        let err = validate(esp, &elf, tmp.path(), None).unwrap_err();
        assert!(err.contains("需要选择串口"));
        assert!(validate(esp, &elf, tmp.path(), Some("/dev/cu.usbmodem1")).is_ok());

        // probe-rs boards need neither serial port nor partition table.
        let rp = find_board(BoardId::Rp2040);
        let rp_elf = tmp.path().join(rp.elf_name);
        fs::write(&rp_elf, b"elf").unwrap();
        assert!(validate(rp, &rp_elf, tmp.path(), None).is_ok());
    }

    #[test]
    fn starting_with_missing_artifact_finishes_with_error() {
        let tmp = tempfile::tempdir().unwrap();
        let session = start(
            BoardId::Stm32f411,
            tmp.path().join("x.elf"),
            tmp.path().to_path_buf(),
            None,
        );
        let mut result = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && result.is_none() {
            if let Some(FlashEvent::Finished(r)) = session.try_recv() {
                result = Some(r);
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
        let err = result.unwrap().unwrap_err();
        assert!(err.contains("固件文件不存在"), "{err}");
    }

    #[test]
    fn progress_labels_cover_all_operations() {
        assert_eq!(op_label(ProgressOperation::Fill), "回填");
        assert_eq!(op_label(ProgressOperation::Erase), "擦除");
        assert_eq!(op_label(ProgressOperation::Program), "写入");
        assert_eq!(op_label(ProgressOperation::Verify), "校验");
    }
}
