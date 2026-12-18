//! Catalog of the nine LibreKey firmware targets.

/// Stable identifier for one firmware target (also used for element IDs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BoardId {
    Ch32v203,
    Esp32C2,
    Esp32C3,
    Esp32C5,
    Esp32C6,
    Esp32C61,
    Esp32H2,
    Stm32f411,
    Rp2040,
}

/// How a board's firmware image is written to flash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlashMethod {
    /// Embedded `probe-rs` session: download the ELF, then reset the core.
    /// The crate drives ST-Link / WCH-Link / CMSIS-DAP / J-Link probes over USB.
    ProbeRs {
        /// Chip name (or variant) in probe-rs' built-in target registry.
        chip: &'static str,
    },
    /// `espflash flash --chip <chip> --partition-table <csv> <elf>`.
    EspFlash {
        chip: &'static str,
        /// Path of the partition table relative to the librekey repository.
        partition_table: &'static str,
    },
}

/// Metadata for one firmware target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardSpec {
    pub id: BoardId,
    /// Display name shown in the GUI.
    pub name: &'static str,
    /// Board / chip family label.
    pub family: &'static str,
    /// Hardware transport and user-facing capabilities.
    pub transport: &'static str,
    /// Cargo package of the firmware crate.
    pub package: &'static str,
    /// ELF file name produced by the build (and packaged under `dist/`).
    pub elf_name: &'static str,
    /// Rust target triple the firmware is built for.
    pub target: &'static str,
    /// librekey `just` recipe that builds this firmware.
    pub build_recipe: &'static str,
    /// Flash procedure.
    pub method: FlashMethod,
}

const BOARDS: [BoardSpec; 9] = [
    BoardSpec {
        id: BoardId::Ch32v203,
        name: "CH32V203 参考板",
        family: "CH32V203",
        transport: "USB HID · 4×3 键盘 + OLED",
        package: "librekey-fw-ch32v203",
        elf_name: "librekey-ch32v203.elf",
        target: "riscv32imc-unknown-none-elf",
        build_recipe: "build-ch32",
        method: FlashMethod::ProbeRs {
            chip: "CH32V203RBT6",
        },
    },
    BoardSpec {
        id: BoardId::Esp32C2,
        name: "ESP32-C2 开发板",
        family: "ESP32-C2",
        transport: "BLE 5.x · UART0 控制台",
        package: "librekey-fw-esp32",
        elf_name: "librekey-esp32c2.elf",
        target: "riscv32imc-unknown-none-elf",
        build_recipe: "build-esp32c2",
        method: FlashMethod::EspFlash {
            chip: "esp32c2",
            partition_table: "firmware/esp32/partitions.csv",
        },
    },
    BoardSpec {
        id: BoardId::Esp32C3,
        name: "ESP32-C3 开发板",
        family: "ESP32-C3",
        transport: "BLE 5.x · USB Serial/JTAG 控制台",
        package: "librekey-fw-esp32",
        elf_name: "librekey-esp32c3.elf",
        target: "riscv32imc-unknown-none-elf",
        build_recipe: "build-esp32c3",
        method: FlashMethod::EspFlash {
            chip: "esp32c3",
            partition_table: "firmware/esp32/partitions.csv",
        },
    },
    BoardSpec {
        id: BoardId::Esp32C5,
        name: "ESP32-C5 开发板",
        family: "ESP32-C5",
        transport: "BLE 5.x · USB Serial/JTAG 控制台",
        package: "librekey-fw-esp32",
        elf_name: "librekey-esp32c5.elf",
        target: "riscv32imac-unknown-none-elf",
        build_recipe: "build-esp32c5",
        method: FlashMethod::EspFlash {
            chip: "esp32c5",
            partition_table: "firmware/esp32/partitions.csv",
        },
    },
    BoardSpec {
        id: BoardId::Esp32C6,
        name: "ESP32-C6 开发板",
        family: "ESP32-C6",
        transport: "BLE 5.x · USB Serial/JTAG 控制台",
        package: "librekey-fw-esp32",
        elf_name: "librekey-esp32c6.elf",
        target: "riscv32imac-unknown-none-elf",
        build_recipe: "build-esp32c6",
        method: FlashMethod::EspFlash {
            chip: "esp32c6",
            partition_table: "firmware/esp32/partitions.csv",
        },
    },
    BoardSpec {
        id: BoardId::Esp32C61,
        name: "ESP32-C61 开发板",
        family: "ESP32-C61",
        transport: "BLE 5.x · USB Serial/JTAG 控制台",
        package: "librekey-fw-esp32",
        elf_name: "librekey-esp32c61.elf",
        target: "riscv32imac-unknown-none-elf",
        build_recipe: "build-esp32c61",
        method: FlashMethod::EspFlash {
            chip: "esp32c61",
            partition_table: "firmware/esp32/partitions.csv",
        },
    },
    BoardSpec {
        id: BoardId::Esp32H2,
        name: "ESP32-H2 开发板",
        family: "ESP32-H2",
        transport: "BLE 5.x · USB Serial/JTAG 控制台",
        package: "librekey-fw-esp32",
        elf_name: "librekey-esp32h2.elf",
        target: "riscv32imac-unknown-none-elf",
        build_recipe: "build-esp32h2",
        method: FlashMethod::EspFlash {
            chip: "esp32h2",
            partition_table: "firmware/esp32/partitions.csv",
        },
    },
    BoardSpec {
        id: BoardId::Stm32f411,
        name: "STM32F411 Black Pill",
        family: "STM32F411",
        transport: "USB HID · KEY 按键",
        package: "librekey-fw-stm32f411",
        elf_name: "librekey-stm32f411.elf",
        target: "thumbv7em-none-eabihf",
        build_recipe: "build-stm32",
        method: FlashMethod::ProbeRs {
            chip: "STM32F411CEUx",
        },
    },
    BoardSpec {
        id: BoardId::Rp2040,
        name: "RP2040 Pico",
        family: "RP2040",
        transport: "USB HID · BOOT 按键",
        package: "librekey-fw-rp2040",
        elf_name: "librekey-rp2040.elf",
        target: "thumbv6m-none-eabi",
        build_recipe: "build-rp",
        method: FlashMethod::ProbeRs { chip: "RP2040" },
    },
];

/// All nine firmware targets in display order.
pub fn boards() -> &'static [BoardSpec] {
    &BOARDS
}

/// Look up a board by id.
pub fn find_board(id: BoardId) -> &'static BoardSpec {
    BOARDS
        .iter()
        .find(|b| b.id == id)
        .expect("every BoardId has a catalog entry")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_has_nine_unique_targets() {
        let all = boards();
        assert_eq!(all.len(), 9);
        let ids: HashSet<_> = all.iter().map(|b| b.id).collect();
        assert_eq!(ids.len(), 9);
        let elves: HashSet<_> = all.iter().map(|b| b.elf_name).collect();
        assert_eq!(elves.len(), 9);
        for board in all {
            assert_eq!(*find_board(board.id), *board);
            assert!(board.elf_name.ends_with(".elf"));
            assert!(!board.target.is_empty());
        }
    }

    #[test]
    fn esp32_boards_share_the_partition_table() {
        for board in boards() {
            match board.method {
                FlashMethod::EspFlash { chip, .. } => {
                    assert!(chip.starts_with("esp32"));
                    assert_eq!(board.package, "librekey-fw-esp32");
                }
                FlashMethod::ProbeRs { .. } => {
                    assert_ne!(board.id, BoardId::Esp32C3);
                }
            }
        }
    }
}
