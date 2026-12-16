//! Per-OS data directory resolution.
//!
//! * macOS   `~/Library/Application Support/librepass`
//! * Linux   `$XDG_DATA_HOME/librepass` or `~/.local/share/librepass`
//! * Windows `%APPDATA%\librepass`

use std::path::{Path, PathBuf};

/// Name of the passkey vault file inside the data directory.
pub const VAULT_FILE_NAME: &str = "vault.dat";

/// Name of the personal items vault file (`.zkv` format) inside the data directory.
pub const ITEMS_VAULT_FILE_NAME: &str = "items.zkv";

/// Default per-user data directory for LibrePass.
pub fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("librepass");
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("librepass");
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Roaming")
                .join("librepass");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("librepass");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("librepass");
        }
    }

    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".librepass")
}

/// Path of the vault file inside `data_dir`.
pub fn vault_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_FILE_NAME)
}

/// Path of the personal items vault (`.zkv`) inside `data_dir`.
pub fn items_vault_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ITEMS_VAULT_FILE_NAME)
}

/// Human-readable OS name used in diagnostics.
pub fn platform_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        std::env::consts::OS
    }
}
