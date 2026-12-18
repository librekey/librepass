//! Host environment self-check (“doctor”) for the LibreKey checkout.
//!
//! Verifies the things the hardware page relies on before any board is
//! plugged in: the checkout itself, a Rust toolchain (`rustc` / `cargo`, also
//! looked up in `~/.cargo/bin` so a Finder-launched app finds it), the four
//! rustup targets the nine firmwares build for, and the ESP32 partition
//! table. Optional tools (`just`) are reported for information only.
//!
//! All checks are read-only and cheap; the desktop runs them on a background
//! thread and renders the result as the sidebar's “环境自检” card.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::catalog::boards;

/// Result of one environment check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoctorState {
    /// Present / satisfied.
    Ok,
    /// Required and missing.
    Missing,
    /// Informational (optional tool, version line).
    Info,
}

/// One environment check row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorItem {
    pub label: String,
    pub state: DoctorState,
    pub detail: String,
    /// Copyable fix command shown under a missing item.
    pub hint: Option<String>,
    /// Render label/detail in a monospace font (target triples, paths).
    pub mono: bool,
}

/// Snapshot of the host environment and the derived checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorReport {
    pub items: Vec<DoctorItem>,
    /// rustup targets required by the catalog that are not installed.
    pub missing_targets: Vec<String>,
    pub rustc: Option<String>,
    pub cargo: Option<String>,
    pub just: Option<String>,
    pub version: Option<String>,
    pub revision: Option<String>,
}

impl DoctorReport {
    /// True when no required item is missing.
    pub fn ready(&self) -> bool {
        !self.items.iter().any(|i| i.state == DoctorState::Missing)
    }

    pub fn missing_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.state == DoctorState::Missing)
            .count()
    }

    /// One-liner to install every missing build target, if any.
    pub fn install_command(&self) -> Option<String> {
        if self.missing_targets.is_empty() {
            None
        } else {
            Some(format!(
                "rustup target add {}",
                self.missing_targets.join(" ")
            ))
        }
    }

    /// Short project identity (`v0.1.0 · 925a5de`).
    pub fn identity(&self) -> String {
        match (&self.version, &self.revision) {
            (Some(v), Some(r)) => format!("v{v} · {r}"),
            (Some(v), None) => format!("v{v}"),
            (None, Some(r)) => r.clone(),
            (None, None) => "未知".to_string(),
        }
    }

    /// Plain-text block for acceptance reports.
    pub fn report_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "- 状态：{}",
            if self.ready() {
                "全部就绪".to_string()
            } else {
                format!("缺少 {} 项", self.missing_count())
            }
        )];
        if let Some(rustc) = &self.rustc {
            lines.push(format!("- rustc：{rustc}"));
        }
        if let Some(cargo) = &self.cargo {
            lines.push(format!("- cargo：{cargo}"));
        }
        if let Some(just) = &self.just {
            lines.push(format!("- just：{just}"));
        }
        lines.push(format!("- 工程版本：{}", self.identity()));
        if self.missing_targets.is_empty() {
            lines.push("- 构建目标：全部已安装".to_string());
        } else {
            lines.push(format!(
                "- 缺失构建目标：{}",
                self.missing_targets.join(" ")
            ));
            if let Some(cmd) = self.install_command() {
                lines.push(format!("  - 修复：`{cmd}`"));
            }
        }
        lines
    }
}

/// The distinct Rust targets the nine firmwares build for, in catalog order.
pub fn required_targets() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for board in boards() {
        if !out.contains(&board.target) {
            out.push(board.target);
        }
    }
    out
}

/// Locate an executable: `PATH` first, then `~/.cargo/bin` (GUI apps launched
/// from Finder/Dock do not inherit the shell's cargo bin entry).
pub fn find_tool(name: &str) -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            if let Some(found) = tool_in_dir(&dir, name) {
                return Some(found);
            }
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))?;
    tool_in_dir(&home.join(".cargo").join("bin"), name)
}

fn tool_in_dir(dir: &Path, name: &str) -> Option<PathBuf> {
    let cand = dir.join(name);
    if cand.is_file() {
        return Some(cand);
    }
    if cfg!(windows) {
        let exe = dir.join(format!("{name}.exe"));
        if exe.is_file() {
            return Some(exe);
        }
    }
    None
}

fn tool_line(name: &str, args: &[&str]) -> Option<String> {
    let path = find_tool(name)?;
    let output = Command::new(path).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()?
        .trim()
        .to_string();
    (!text.is_empty()).then_some(text)
}

/// Run the full environment check against a librekey checkout.
pub fn check(root: &Path) -> DoctorReport {
    let rustc = tool_line("rustc", &["--version"]);
    let cargo = tool_line("cargo", &["--version"]);
    let just = tool_line("just", &["--version"]);
    let version = read_workspace_version(root);
    let revision = read_git_revision(root);
    let installed: HashSet<String> = installed_targets().into_iter().collect();
    let required = required_targets();
    let missing_targets: Vec<String> = required
        .iter()
        .filter(|t| !installed.contains(**t))
        .map(|t| t.to_string())
        .collect();

    let mut items = Vec::new();

    let has_cargo_toml = root.join("Cargo.toml").is_file();
    items.push(DoctorItem {
        label: "LibreKey 工程".to_string(),
        state: if has_cargo_toml {
            DoctorState::Ok
        } else {
            DoctorState::Missing
        },
        detail: if has_cargo_toml {
            format!(
                "v{} 检出目录可用",
                version.clone().unwrap_or_else(|| "?".to_string())
            )
        } else {
            format!("未找到 {}（用 --librekey-root 指定）", root.display())
        },
        hint: if has_cargo_toml {
            None
        } else {
            Some("启动参数：--librekey-root <LibreKey 路径>".to_string())
        },
        mono: false,
    });

    items.push(DoctorItem {
        label: "Rust 编译器".to_string(),
        state: if rustc.is_some() {
            DoctorState::Ok
        } else {
            DoctorState::Missing
        },
        detail: rustc.clone().unwrap_or_else(|| "未找到 rustc".to_string()),
        hint: if rustc.is_some() {
            None
        } else {
            Some("安装 Rust 工具链：https://rustup.rs".to_string())
        },
        mono: false,
    });

    items.push(DoctorItem {
        label: "Cargo".to_string(),
        state: if cargo.is_some() {
            DoctorState::Ok
        } else {
            DoctorState::Missing
        },
        detail: cargo.clone().unwrap_or_else(|| "未找到 cargo".to_string()),
        hint: if cargo.is_some() {
            None
        } else {
            Some("安装 Rust 工具链：https://rustup.rs".to_string())
        },
        mono: false,
    });

    let partitions = root.join("firmware/esp32/partitions.csv");
    let has_partitions = partitions.is_file();
    items.push(DoctorItem {
        label: "ESP32 分区表".to_string(),
        state: if has_partitions {
            DoctorState::Ok
        } else {
            DoctorState::Missing
        },
        detail: if has_partitions {
            "firmware/esp32/partitions.csv".to_string()
        } else {
            "缺少 firmware/esp32/partitions.csv（ESP32 烧录需要）".to_string()
        },
        hint: None,
        mono: has_partitions,
    });

    for target in required {
        let ok = installed.contains(target);
        items.push(DoctorItem {
            label: target.to_string(),
            state: if ok {
                DoctorState::Ok
            } else {
                DoctorState::Missing
            },
            detail: if ok {
                "已安装".to_string()
            } else {
                "未安装".to_string()
            },
            hint: if ok {
                None
            } else {
                Some(format!("rustup target add {target}"))
            },
            mono: true,
        });
    }

    items.push(DoctorItem {
        label: "just".to_string(),
        state: DoctorState::Info,
        detail: just
            .clone()
            .map(|v| format!("{v} · 可选，界内构建/烧录不依赖"))
            .unwrap_or_else(|| "未安装 · 可选，界内构建/烧录不依赖".to_string()),
        hint: None,
        mono: false,
    });

    DoctorReport {
        items,
        missing_targets,
        rustc,
        cargo,
        just,
        version,
        revision,
    }
}

/// Installed rustup targets: `rustup target list --installed`, falling back to
/// the directories under `<sysroot>/lib/rustlib` when rustup is unavailable.
pub fn installed_targets() -> Vec<String> {
    if let Some(rustup) = find_tool("rustup")
        && let Ok(output) = Command::new(rustup)
            .args(["target", "list", "--installed"])
            .output()
        && output.status.success()
    {
        let list = parse_target_lines(&String::from_utf8_lossy(&output.stdout));
        if !list.is_empty() {
            return list;
        }
    }
    if let Some(rustc) = find_tool("rustc")
        && let Ok(output) = Command::new(rustc).args(["--print", "sysroot"]).output()
        && output.status.success()
    {
        let sysroot = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
        let libdir = sysroot.join("lib").join("rustlib");
        if let Ok(entries) = std::fs::read_dir(libdir) {
            let mut out: Vec<String> = entries
                .filter_map(|e| e.ok())
                .filter(|e| e.path().is_dir())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|name| name.contains('-') && name != "etc" && name != "src")
                .collect();
            out.sort();
            return out;
        }
    }
    Vec::new()
}

/// Split `rustup target list --installed` output into target triples.
pub fn parse_target_lines(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if !t.is_empty() && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    }
    out
}

/// `version = "x.y.z"` under `[workspace.package]` in the checkout's Cargo.toml.
pub fn read_workspace_version(root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(root.join("Cargo.toml")).ok()?;
    let mut in_section = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_section = line == "[workspace.package]";
            continue;
        }
        if in_section
            && let Some(rest) = line.strip_prefix("version")
            && let Some(value) = rest.trim_start().strip_prefix('=')
        {
            let value = value.trim().trim_matches('"');
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Short commit hash from `.git/HEAD`, resolving loose refs and `packed-refs`
/// without spawning git.
pub fn read_git_revision(root: &Path) -> Option<String> {
    let git = root.join(".git");
    if git.is_file() {
        // Worktree: `.git` is a file pointing at the real git dir.
        let pointer = std::fs::read_to_string(&git).ok()?;
        let dir = pointer.trim().strip_prefix("gitdir:")?.trim();
        let git = root.join(dir);
        return read_git_dir(&git);
    }
    read_git_dir(&git)
}

fn read_git_dir(git: &Path) -> Option<String> {
    let head = std::fs::read_to_string(git.join("HEAD")).ok()?;
    let head = head.trim();
    let hash = if let Some(reference) = head.strip_prefix("ref:") {
        let reference = reference.trim();
        match std::fs::read_to_string(git.join(reference)) {
            Ok(text) => text.trim().to_string(),
            Err(_) => {
                let packed = std::fs::read_to_string(git.join("packed-refs")).ok()?;
                packed.lines().find_map(|line| {
                    let mut parts = line.split_whitespace();
                    let hash = parts.next()?;
                    let name = parts.next()?;
                    (name == reference && !hash.starts_with('#')).then(|| hash.to_string())
                })?
            }
        }
    } else {
        head.to_string()
    };
    if hash.len() < 7 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(hash.chars().take(7).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_targets_cover_the_catalog() {
        let targets = required_targets();
        assert_eq!(
            targets,
            vec![
                "riscv32imc-unknown-none-elf",
                "riscv32imac-unknown-none-elf",
                "thumbv7em-none-eabihf",
                "thumbv6m-none-eabi",
            ]
        );
    }

    #[test]
    fn parses_installed_target_lines() {
        let text =
            "riscv32imc-unknown-none-elf\n\nthumbv6m-none-eabi\nriscv32imc-unknown-none-elf\n";
        assert_eq!(
            parse_target_lines(text),
            vec!["riscv32imc-unknown-none-elf", "thumbv6m-none-eabi"]
        );
    }

    #[test]
    fn reads_workspace_version_and_git_revision() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"1.2.3\"\nedition = \"2024\"\n",
        )
        .unwrap();
        assert_eq!(read_workspace_version(tmp.path()).as_deref(), Some("1.2.3"));

        let git = tmp.path().join(".git");
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/master\n").unwrap();
        std::fs::write(
            git.join("refs/heads/master"),
            "925a5de9705116ca98bf88b4d5a3d85ec69abe3f\n",
        )
        .unwrap();
        assert_eq!(read_git_revision(tmp.path()).as_deref(), Some("925a5de"));

        // Detached HEAD.
        std::fs::write(git.join("HEAD"), "abcdef1234567890\n").unwrap();
        assert_eq!(read_git_revision(tmp.path()).as_deref(), Some("abcdef1"));

        // Packed refs fallback.
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            git.join("packed-refs"),
            "# pack-refs with: peeled\n1111111deadbeef refs/heads/main\n",
        )
        .unwrap();
        assert_eq!(read_git_revision(tmp.path()).as_deref(), Some("1111111"));
    }

    #[test]
    fn check_flags_a_missing_checkout_and_accepts_a_fake_one() {
        let empty = tempfile::tempdir().unwrap();
        let report = check(empty.path());
        assert!(!report.ready());
        assert!(
            report
                .items
                .iter()
                .any(|i| i.label == "LibreKey 工程" && i.state == DoctorState::Missing)
        );
        let targets: Vec<_> = report
            .items
            .iter()
            .filter(|i| i.state == DoctorState::Missing && i.hint.is_some())
            .collect();
        assert!(!targets.is_empty() || report.ready());

        let fake = tempfile::tempdir().unwrap();
        std::fs::write(
            fake.path().join("Cargo.toml"),
            "[workspace.package]\nversion = \"0.9.9\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(fake.path().join("firmware/esp32")).unwrap();
        std::fs::write(
            fake.path().join("firmware/esp32/partitions.csv"),
            "nvs,data\n",
        )
        .unwrap();
        let report = check(fake.path());
        assert_eq!(report.version.as_deref(), Some("0.9.9"));
        let project = report
            .items
            .iter()
            .find(|i| i.label == "LibreKey 工程")
            .unwrap();
        assert_eq!(project.state, DoctorState::Ok);
        let parts = report
            .items
            .iter()
            .find(|i| i.label == "ESP32 分区表")
            .unwrap();
        assert_eq!(parts.state, DoctorState::Ok);
    }

    #[test]
    fn report_helpers_format_status_and_install_hint() {
        let report = DoctorReport {
            items: vec![DoctorItem {
                label: "thumbv6m-none-eabi".to_string(),
                state: DoctorState::Missing,
                detail: "未安装".to_string(),
                hint: Some("rustup target add thumbv6m-none-eabi".to_string()),
                mono: true,
            }],
            missing_targets: vec!["thumbv6m-none-eabi".to_string()],
            rustc: Some("rustc 1.100.1".to_string()),
            cargo: Some("cargo 1.100.1".to_string()),
            just: None,
            version: Some("0.1.0".to_string()),
            revision: Some("925a5de".to_string()),
        };
        assert!(!report.ready());
        assert_eq!(report.missing_count(), 1);
        assert_eq!(
            report.install_command().as_deref(),
            Some("rustup target add thumbv6m-none-eabi")
        );
        assert_eq!(report.identity(), "v0.1.0 · 925a5de");
        let lines = report.report_lines();
        assert!(lines[0].contains("缺少 1 项"));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("修复") && l.contains("rustup target add"))
        );
    }
}
