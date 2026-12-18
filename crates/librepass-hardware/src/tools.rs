//! Embedded flashing engines and USB debug-probe discovery.
//!
//! LibrePass no longer shells out to `probe-rs` / `espflash` / `wlink`
//! binaries: both flashers are linked into the application as library crates
//! (`probe-rs` 0.32 for SWD/JTAG probes including WCH-Link, `espflash` 4.7 for
//! the ESP32 ROM serial loader). This module exposes what is embedded for the
//! GUI and lists currently attached debug probes.

/// One embedded flashing engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineInfo {
    /// Crate name.
    pub name: &'static str,
    /// Version linked into the binary.
    pub version: &'static str,
    /// What the engine drives.
    pub detail: &'static str,
}

/// The engines compiled into `librepass-hardware`.
pub fn embedded_engines() -> [EngineInfo; 2] {
    [
        EngineInfo {
            name: "probe-rs",
            version: "0.32",
            detail: "ST-Link / WCH-Link / CMSIS-DAP / J-Link（USB 直连）",
        },
        EngineInfo {
            name: "espflash",
            version: "4.7",
            detail: "ESP32-C2/C3/C5/C6/C61/H2（串口直连）",
        },
    ]
}

/// Names of debug probes currently visible on USB (via probe-rs' probe lister).
///
/// Never opens a probe; an empty list simply means nothing is attached (or the
/// USB bus cannot be enumerated in this environment).
pub fn list_debug_probes() -> Vec<String> {
    let _guard = crate::lock_hardware_enum();
    let lister = probe_rs::probe::list::Lister::new();
    lister
        .list_all()
        .into_iter()
        .map(|probe| {
            let mut text = format!(
                "{} · {:04x}:{:04x}",
                probe.identifier, probe.vendor_id, probe.product_id
            );
            if let Some(serial) = probe.serial_number.filter(|s| !s.is_empty()) {
                text.push_str(&format!(" · SN {serial}"));
            }
            text
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_engines_are_listed() {
        let engines = embedded_engines();
        assert_eq!(engines.len(), 2);
        assert_eq!(engines[0].name, "probe-rs");
        assert_eq!(engines[1].name, "espflash");
        assert!(
            engines
                .iter()
                .all(|e| !e.version.is_empty() && !e.detail.is_empty())
        );
    }

    #[test]
    fn listing_debug_probes_never_panics() {
        let _ = list_debug_probes();
    }
}
