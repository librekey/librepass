//! Locating built LibreKey firmware images.
//!
//! Lookup order for a board's ELF:
//! 1. the newest `dist/librekey-<version>-<rev>/` package directory that
//!    contains the ELF (what `just package` produces);
//! 2. `target/<triple>/release/<elf>` (a plain `cargo build --release`);
//! 3. `target/release/<elf>` (host-arch fallback, rarely present).

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::catalog::BoardSpec;

/// Where an artifact was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactSource {
    /// Packaged `dist/librekey-*` directory.
    Dist,
    /// Cargo `target/` tree.
    Target,
}

impl ArtifactSource {
    pub fn label(self) -> &'static str {
        match self {
            ArtifactSource::Dist => "dist",
            ArtifactSource::Target => "target",
        }
    }
}

/// A built firmware image on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub path: PathBuf,
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub source: ArtifactSource,
}

/// Resolve the librekey checkout path: explicit value, then `LIBREKEY_ROOT`,
/// then the sibling `../librekey` directory (canonicalized when possible).
pub fn resolve_root(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Some(env) = std::env::var_os("LIBREKEY_ROOT")
        && !env.is_empty()
    {
        return PathBuf::from(env);
    }
    let sibling = PathBuf::from("../librekey");
    if sibling.join("Cargo.toml").is_file() {
        sibling.canonicalize().unwrap_or(sibling)
    } else {
        sibling
    }
}

/// Find a board's firmware ELF inside a librekey checkout.
pub fn find_artifact(root: &Path, board: &BoardSpec) -> Option<Artifact> {
    // 1. Newest dist package containing this ELF.
    let dist = root.join("dist");
    if let Ok(entries) = std::fs::read_dir(&dist) {
        let mut candidates: Vec<Artifact> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .filter_map(|e| {
                let path = e.path().join(board.elf_name);
                artifact_at(path, ArtifactSource::Dist)
            })
            .collect();
        candidates.sort_by(|a, b| b.modified.cmp(&a.modified));
        if let Some(best) = candidates.into_iter().next() {
            return Some(best);
        }
    }
    // 2. target/<triple>/release: cargo emits the bare binary name for
    //    CH32V203 / STM32F411 / RP2040 and a per-chip copy (`librekey-esp32c3`)
    //    for the ESP32 family; accept the packaged `.elf` name too.
    let stem = board.elf_name.trim_end_matches(".elf");
    let release_dir = root.join("target").join(board.target).join("release");
    for name in [board.elf_name, stem] {
        if let Some(found) = artifact_at(release_dir.join(name), ArtifactSource::Target) {
            return Some(found);
        }
    }
    // 3. target/release.
    let host_dir = root.join("target").join("release");
    for name in [board.elf_name, stem] {
        if let Some(found) = artifact_at(host_dir.join(name), ArtifactSource::Target) {
            return Some(found);
        }
    }
    None
}

fn artifact_at(path: PathBuf, source: ArtifactSource) -> Option<Artifact> {
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(Artifact {
        path,
        size: meta.len(),
        modified: meta.modified().ok(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{BoardId, find_board};

    fn touch(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn finds_elf_in_dist_and_prefers_newest_package() {
        let tmp = tempfile::tempdir().unwrap();
        let board = find_board(BoardId::Ch32v203);
        let old = tmp
            .path()
            .join("dist/librekey-0.1.0-aaa")
            .join(board.elf_name);
        let new = tmp
            .path()
            .join("dist/librekey-0.1.0-bbb")
            .join(board.elf_name);
        touch(&old, b"old");
        touch(&new, b"newer-build");
        // Make the mtimes deterministic: old is older than new.
        let old_time = SystemTime::now() - std::time::Duration::from_secs(3600);
        let new_time = SystemTime::now();
        set_mtime(&old, old_time);
        set_mtime(&new, new_time);

        let found = find_artifact(tmp.path(), board).unwrap();
        assert_eq!(found.source, ArtifactSource::Dist);
        assert_eq!(found.path, new);
        assert_eq!(found.size, 11);
    }

    #[test]
    fn falls_back_to_target_triple_release() {
        let tmp = tempfile::tempdir().unwrap();
        let board = find_board(BoardId::Rp2040);
        let path = tmp
            .path()
            .join("target")
            .join(board.target)
            .join("release")
            .join(board.elf_name);
        touch(&path, b"rp-elf");
        let found = find_artifact(tmp.path(), board).unwrap();
        assert_eq!(found.source, ArtifactSource::Target);
        assert_eq!(found.path, path);
    }

    #[test]
    fn finds_bare_cargo_outputs_in_target_tree() {
        let tmp = tempfile::tempdir().unwrap();
        // CH32V203: cargo writes `librekey-ch32v203` without the .elf suffix.
        let ch32 = find_board(BoardId::Ch32v203);
        let ch32_path = tmp
            .path()
            .join("target")
            .join(ch32.target)
            .join("release")
            .join("librekey-ch32v203");
        touch(&ch32_path, b"ch32");
        let found = find_artifact(tmp.path(), ch32).unwrap();
        assert_eq!(found.source, ArtifactSource::Target);
        assert_eq!(found.path, ch32_path);

        // ESP32-C6: the per-chip copy `librekey-esp32c6` (not the shared
        // `librekey-esp32` binary) is what the build produces for flashing.
        let c6 = find_board(BoardId::Esp32C6);
        let dir = tmp.path().join("target").join(c6.target).join("release");
        touch(&dir.join("librekey-esp32"), b"shared");
        assert!(find_artifact(tmp.path(), c6).is_none());
        touch(&dir.join("librekey-esp32c6"), b"c6");
        let found = find_artifact(tmp.path(), c6).unwrap();
        assert_eq!(found.path, dir.join("librekey-esp32c6"));
    }

    #[test]
    fn missing_checkout_or_missing_elf_returns_none() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(find_artifact(tmp.path(), find_board(BoardId::Esp32C3)).is_none());
        assert!(find_artifact(&tmp.path().join("nope"), find_board(BoardId::Esp32C3)).is_none());
    }

    #[test]
    fn explicit_root_wins_over_environment() {
        let explicit = Path::new("/tmp/explicit-librekey");
        assert_eq!(resolve_root(Some(explicit)), explicit);
    }

    fn set_mtime(path: &Path, time: SystemTime) {
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(time))
            .unwrap();
    }
}
