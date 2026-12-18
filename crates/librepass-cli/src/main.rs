//! `librepass` — command-line interface for the LibrePass software passkey
//! authenticator simulator.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};

use librekey_core::storage::Storage;
use librepass_core::config;
use librepass_core::info::DeviceInfo;
use librepass_core::platform::spawn_stdin_presence;
use librepass_core::transport::{hid, tcp};
use librepass_core::vault::{self, DEFAULT_ITERATIONS, FileStorage};
use librepass_core::webauthn::{
    self, AssertionExpectation, AssertionOptions, RegistrationExpectation, RegistrationOptions,
};
use librepass_core::{Device, Error, PresenceMode, b64url_decode, b64url_encode, decode_id};

mod pin_prompt;
use pin_prompt::{PinAnswerer, spawn_pin_responder};

#[derive(Parser)]
#[command(
    name = "librepass",
    version,
    about = "LibrePass — software passkey (FIDO2/CTAP2) authenticator simulator",
    long_about = "LibrePass simulates a FIDO2/passkey security key in software on Linux, macOS and Windows.\n\
                  It reuses the LibreKey protocol core, stores credentials in an optionally encrypted vault,\n\
                  and can simulate WebAuthn ceremonies or expose a CTAPHID transport (TCP bridge or virtual HID)."
)]
struct Cli {
    /// Directory holding vault.dat (defaults to the OS application-data directory)
    #[arg(long, global = true, env = "LIBREPASS_DATA_DIR", value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// Vault passphrase (prefer the LIBREPASS_PASSPHRASE environment variable;
    /// prompted on a terminal when the vault is encrypted)
    #[arg(
        long,
        global = true,
        env = "LIBREPASS_PASSPHRASE",
        hide_env_values = true,
        value_name = "PW"
    )]
    passphrase: Option<String>,

    /// Onboard PIN for uv=true ceremonies without a terminal prompt (prefer
    /// the LIBREPASS_PIN environment variable)
    #[arg(
        long,
        global = true,
        env = "LIBREPASS_PIN",
        hide_env_values = true,
        value_name = "PIN"
    )]
    pin: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show authenticator getInfo, vault state and platform capabilities
    Info {
        /// Emit JSON instead of a human-readable report
        #[arg(long)]
        json: bool,
    },
    /// List credentials stored in the vault
    List {
        /// Emit JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Remove one credential from the vault (offline management)
    Remove {
        /// Credential ID (hex or base64url)
        credential_id: String,
    },
    /// Wipe all credentials and reset the authenticator
    Reset {
        /// Do not ask for confirmation
        #[arg(long)]
        yes: bool,
    },
    /// Vault inspection and at-rest encryption
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    /// Simulate a WebAuthn registration (CTAP2 makeCredential) and print the
    /// browser-shaped PublicKeyCredential JSON
    Register(RegisterArgs),
    /// Simulate a WebAuthn authentication (CTAP2 getAssertion) and print the
    /// browser-shaped assertion JSON
    Login(LoginArgs),
    /// Verify a login assertion JSON against the RP policy and the COSE public
    /// key printed by register
    VerifyAssertion(VerifyArgs),
    /// Verify a registration JSON (attestation + clientDataJSON) against the
    /// RP policy
    VerifyRegistration(VerifyRegistrationArgs),
    /// Inspect or change the onboard PIN mode of the vault
    Pin {
        #[command(subcommand)]
        cmd: PinCmd,
    },
    /// Run a self-contained register -> login -> verify demo on a temporary vault
    Demo,
    /// Run the persistent authenticator daemon over a transport
    Run(RunArgs),
    /// Check the environment: data dir, vault and virtual HID availability
    Doctor,
    /// Manage the encrypted personal items vault (passwords / notes / cards /
    /// TOTP, `.zkv` format shared with the desktop app's 保险箱 page)
    #[cfg(feature = "items")]
    Items {
        /// Items vault file (defaults to items.zkv in the data directory)
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
        #[command(subcommand)]
        cmd: ItemsCmd,
    },
}

#[cfg(feature = "items")]
#[derive(Subcommand)]
enum ItemsCmd {
    /// Create a new empty items vault
    Init,
    /// List items (optionally filtered by an FTS query / template / favorites)
    Ls {
        #[arg(long)]
        json: bool,
        /// Full-text query over titles and non-secret fields
        #[arg(short = 'q', long)]
        query: Option<String>,
        /// Only items of this template id (password, note, card, wifi, ...)
        #[arg(short = 't', long)]
        template: Option<String>,
        /// Only favorites
        #[arg(long)]
        favorite: bool,
    },
    /// Show one item's fields
    Get {
        id: i64,
        /// Print only this field's raw value
        #[arg(short = 'f', long)]
        field: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Print the current TOTP code of an item
    Otp { id: i64 },
    /// Add an item from a template
    Add {
        #[arg(long)]
        title: String,
        #[arg(long)]
        template: String,
        /// Field assignment `name=value` (repeatable)
        #[arg(long = "set", value_name = "K=V")]
        set: Vec<String>,
        /// Fill the password Secret field with a generated password
        #[arg(long, num_args = 0..=1, default_missing_value = "20", value_name = "LEN")]
        gen_password: Option<usize>,
        /// TOTP secret or otpauth:// URI written to the Totp field
        #[arg(long, value_name = "URI|SECRET")]
        otpauth: Option<String>,
        /// Mark the item as a favorite
        #[arg(long)]
        favorite: bool,
    },
    /// Delete an item
    Rm { id: i64 },
    /// Export all items as a JSON backup
    Export {
        #[arg(short = 'o', long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Import items from a JSON backup (always creates new ids)
    Import {
        #[arg(short = 'i', long, value_name = "FILE")]
        input: Option<PathBuf>,
    },
    /// Generate a strong random password (no vault needed)
    Gen {
        #[arg(default_value = "20")]
        length: usize,
        /// Letters + digits only
        #[arg(long)]
        no_symbols: bool,
        /// Drop visually ambiguous characters
        #[arg(long)]
        no_ambiguous: bool,
    },
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Show the vault path, encryption status and size
    Status,
    /// Encrypt an existing plaintext vault with a passphrase
    Encrypt,
}

#[derive(Subcommand)]
enum PinCmd {
    /// Show PIN state, UV mode and the getInfo PIN options
    Status,
    /// Switch the vault to onboard PIN mode (PIN entered on the device/terminal)
    Onboard,
    /// Switch the vault back to clientPIN mode (browser PIN/UV auth protocol)
    Client,
    /// Change the onboard PIN (prompts for current, new, repeat)
    Change,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum PresenceArg {
    /// Confirm automatically (hands-free simulation)
    Auto,
    /// Ask on the terminal: Enter approves, "no" cancels
    Ask,
    /// Always decline
    Deny,
}

impl PresenceArg {
    fn to_mode(self) -> PresenceMode {
        match self {
            PresenceArg::Auto => PresenceMode::Auto,
            PresenceArg::Ask => PresenceMode::Interactive,
            PresenceArg::Deny => PresenceMode::Deny,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TransportArg {
    /// User-space virtual FIDO HID device (Linux uhid, macOS IOHIDUserDevice)
    Hid,
    /// CTAPHID over TCP (64-byte report frames); works on every OS
    Tcp,
}

#[derive(Args)]
struct RegisterArgs {
    /// Relying party ID (e.g. example.com)
    #[arg(long)]
    rp_id: String,
    /// Relying party display name (defaults to rp-id)
    #[arg(long)]
    rp_name: Option<String>,
    /// User ID (UTF-8 string, 1..=64 bytes)
    #[arg(long)]
    user_id: String,
    /// User name (defaults to user-id)
    #[arg(long)]
    user_name: Option<String>,
    /// User display name (defaults to user-name)
    #[arg(long)]
    user_display_name: Option<String>,
    /// WebAuthn origin (defaults to https://<rp-id>)
    #[arg(long)]
    origin: Option<String>,
    /// Challenge (base64url); random 32 bytes if omitted
    #[arg(long)]
    challenge: Option<String>,
    /// Create a non-resident (server-side) credential instead of a discoverable passkey
    #[arg(long)]
    non_resident: bool,
    /// credProtect extension level (1..=3)
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=3))]
    cred_protect: Option<u8>,
    /// Request user verification (uv=true): prompts for the onboard PIN
    #[arg(long)]
    uv: bool,
    /// Do not put existing credentials for this user/RP into excludeList
    #[arg(long)]
    no_exclude: bool,
    /// User-presence policy
    #[arg(long, value_enum, default_value = "auto")]
    presence: PresenceArg,
    /// Print compact single-line JSON
    #[arg(long)]
    compact: bool,
}

#[derive(Args)]
struct LoginArgs {
    /// Relying party ID (e.g. example.com)
    #[arg(long)]
    rp_id: String,
    /// WebAuthn origin (defaults to https://<rp-id>)
    #[arg(long)]
    origin: Option<String>,
    /// Challenge (base64url); random 32 bytes if omitted
    #[arg(long)]
    challenge: Option<String>,
    /// Allowed credential ID (hex or base64url); repeatable. When omitted a
    /// discoverable passkey for the RP is used.
    #[arg(long = "credential-id", value_name = "ID")]
    credential_ids: Vec<String>,
    /// Request user verification (uv=true): prompts for the onboard PIN
    #[arg(long)]
    uv: bool,
    /// Return every assertion when several discoverable passkeys match
    /// (the browser's getNextAssertion loop); prints `{"credentials":[...]}`
    #[arg(long)]
    all: bool,
    /// User-presence policy
    #[arg(long, value_enum, default_value = "auto")]
    presence: PresenceArg,
    /// Print compact single-line JSON
    #[arg(long)]
    compact: bool,
}

#[derive(Args)]
struct VerifyArgs {
    /// Relying party ID the assertion was created for
    #[arg(long)]
    rp_id: String,
    /// COSE public key from the register output's `publicKeyCose` field (base64url)
    #[arg(long)]
    cose_key: String,
    /// Path to the JSON printed by `librepass login`
    #[arg(long)]
    assertion: PathBuf,
    /// Expected challenge (base64url) that was sent to the browser
    #[arg(long)]
    challenge: Option<String>,
    /// Expected origin (e.g. https://example.com)
    #[arg(long)]
    origin: Option<String>,
    /// Require the UV flag (user verification)
    #[arg(long)]
    require_uv: bool,
    /// Previous signature counter for clone detection (0 = first use)
    #[arg(long, default_value_t = 0, value_name = "N")]
    last_sign_count: u32,
}

#[derive(Args)]
struct VerifyRegistrationArgs {
    /// Path to the JSON printed by `librepass register`
    #[arg(long)]
    registration: PathBuf,
    /// Relying party ID the registration was created for
    #[arg(long)]
    rp_id: String,
    /// Expected challenge (base64url) that was sent to the browser
    #[arg(long)]
    challenge: Option<String>,
    /// Expected origin (e.g. https://example.com)
    #[arg(long)]
    origin: Option<String>,
    /// Require the UV flag (user verification)
    #[arg(long)]
    require_uv: bool,
}

#[derive(Args)]
struct RunArgs {
    /// Transport to expose
    #[arg(long, value_enum, default_value = "hid")]
    transport: TransportArg,
    /// Listen address for `--transport tcp`
    #[arg(long, default_value = "127.0.0.1:3210")]
    listen: String,
    /// User-presence policy (ask = confirm on this terminal)
    #[arg(long, value_enum, default_value = "ask")]
    presence: PresenceArg,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

/// Global options shared by all subcommands.
#[derive(Clone)]
struct Globals {
    data_dir: Option<PathBuf>,
    passphrase: Option<String>,
    pin: Option<String>,
}

fn run(cli: Cli) -> Result<(), Error> {
    let globals = Globals {
        data_dir: cli.data_dir,
        passphrase: cli.passphrase,
        pin: cli.pin,
    };
    match cli.command {
        Command::Info { json } => cmd_info(&globals, json),
        Command::List { json } => cmd_list(&globals, json),
        Command::Remove { credential_id } => cmd_remove(&globals, &credential_id),
        Command::Reset { yes } => cmd_reset(&globals, yes),
        Command::Vault { cmd } => cmd_vault(&globals, cmd),
        Command::Register(args) => cmd_register(&globals, args),
        Command::Login(args) => cmd_login(&globals, args),
        Command::VerifyAssertion(args) => cmd_verify_assertion(args),
        Command::VerifyRegistration(args) => cmd_verify_registration(args),
        Command::Pin { cmd } => cmd_pin(&globals, cmd),
        Command::Demo => cmd_demo(),
        Command::Run(args) => cmd_run(&globals, args),
        Command::Doctor => cmd_doctor(&globals),
        #[cfg(feature = "items")]
        Command::Items { file, cmd } => cmd_items(&globals, file, cmd),
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn data_dir(cli: &Globals) -> PathBuf {
    cli.data_dir
        .clone()
        .unwrap_or_else(config::default_data_dir)
}

fn vault_file(cli: &Globals) -> PathBuf {
    config::vault_path(&data_dir(cli))
}

fn decode_challenge(arg: Option<String>) -> Result<Vec<u8>, Error> {
    match arg {
        Some(s) => b64url_decode(&s)
            .map_err(|e| Error::InvalidInput(format!("invalid --challenge (base64url): {e}"))),
        None => Ok(Vec::new()),
    }
}

/// Resolve the passphrase for opening the vault: flag/env first, then an
/// interactive prompt when the vault is encrypted and stdin is a terminal.
fn resolve_passphrase(cli: &Globals) -> Result<Option<String>, Error> {
    if let Some(pw) = &cli.passphrase {
        return Ok(Some(pw.clone()));
    }
    let path = vault_file(cli);
    if path.exists() {
        let status = vault::vault_status(&path)?;
        if status.encrypted && std::io::stdin().is_terminal() {
            let pw = rpassword::prompt_password("Vault passphrase: ")?;
            return Ok(Some(pw));
        }
    }
    Ok(None)
}

fn maybe_notice_plaintext(path: &Path, passphrase: Option<&str>) -> Result<(), Error> {
    if passphrase.is_none() {
        let status = vault::vault_status(path)?;
        if !status.exists {
            eprintln!(
                "note: creating an unencrypted vault at {} (set LIBREPASS_PASSPHRASE to encrypt at rest)",
                path.display()
            );
        } else if !status.encrypted {
            eprintln!(
                "note: vault {} is unencrypted (set LIBREPASS_PASSPHRASE or run `librepass vault encrypt`)",
                path.display()
            );
        }
    }
    Ok(())
}

fn build_device(
    path: &Path,
    passphrase: Option<&str>,
    presence: PresenceArg,
) -> Result<Device, Error> {
    let mode = presence.to_mode();
    let device = Device::open(path, passphrase, mode)?;
    if mode == PresenceMode::Interactive {
        spawn_stdin_presence(device.platform().signal());
    }
    Ok(device)
}

/// Answer onboard PIN prompts (`Prompt::Pin`) on the terminal or from `--pin`.
fn spawn_pin_ui(device: &Device, pin: Option<&str>) {
    let answerer = match pin {
        Some(pin) => PinAnswerer::Fixed(pin.to_string()),
        None => PinAnswerer::Prompt,
    };
    spawn_pin_responder(device.platform().signal(), answerer);
}

/// uv=true needs onboard PIN mode: clientPIN (browser PIN/UV auth protocol)
/// is not driven by these simulation commands.
fn require_onboard_pin_mode(device: &Device) -> Result<(), Error> {
    if device.engine().state().uv_internal() {
        Ok(())
    } else {
        Err(Error::InvalidInput(
            "uv=true needs onboard PIN mode, but this vault uses clientPIN mode; \
             run `librepass pin onboard` first (or use the GUI simulator)"
                .into(),
        ))
    }
}

fn print_json(value: &serde_json::Value, compact: bool) -> Result<(), Error> {
    let text = if compact {
        serde_json::to_string(value)?
    } else {
        serde_json::to_string_pretty(value)?
    };
    println!("{text}");
    Ok(())
}

// ---------------------------------------------------------------------------
// info / list / remove / reset
// ---------------------------------------------------------------------------

fn cmd_info(cli: &Globals, as_json: bool) -> Result<(), Error> {
    let dir = data_dir(cli);
    let path = config::vault_path(&dir);
    let passphrase = resolve_passphrase(cli)?;
    let status = vault::vault_status(&path)?;
    let mut device = build_device(&path, passphrase.as_deref(), PresenceArg::Auto)?;
    let info = DeviceInfo::parse(&device.get_info()?)?;
    let state = device.engine().state();
    let total = state.cred_count;
    let resident = state.creds[..total]
        .iter()
        .filter(|c| c.is_resident())
        .count();

    if as_json {
        let value = serde_json::json!({
            "platform": config::platform_name(),
            "arch": std::env::consts::ARCH,
            "dataDir": dir,
            "vault": {
                "path": path,
                "exists": status.exists,
                "encrypted": status.encrypted,
                "iterations": status.iterations,
                "fileSize": status.file_size,
                "snapshotSize": status.snapshot_size,
                "capacity": vault::CAPACITY,
            },
            "virtualHid": match hid::availability() { Ok(name) => serde_json::json!({"available": true, "backend": name}), Err(reason) => serde_json::json!({"available": false, "reason": reason}) },
            "credentials": {"total": total, "resident": resident, "max": librekey_core::state::MAX_CREDENTIALS},
            "getInfo": info,
        });
        return print_json(&value, false);
    }

    println!(
        "Platform: {} ({})",
        config::platform_name(),
        std::env::consts::ARCH
    );
    match hid::availability() {
        Ok(name) => println!("Virtual HID: available — {name}"),
        Err(reason) => println!("Virtual HID: unavailable — {reason}"),
    }
    println!("Data dir: {}", dir.display());
    if !status.exists {
        println!(
            "Vault: {} (not created yet; capacity {} bytes)",
            path.display(),
            vault::CAPACITY
        );
    } else if status.encrypted {
        println!(
            "Vault: {} — encrypted (AES-256-GCM, PBKDF2-HMAC-SHA256 {} iterations)",
            path.display(),
            status.iterations
        );
        println!(
            "Vault size: {} / {} bytes (on disk {} bytes)",
            status.snapshot_size,
            vault::CAPACITY,
            status.file_size
        );
    } else {
        println!("Vault: {} — unencrypted (development mode)", path.display());
        println!(
            "Vault size: {} / {} bytes",
            status.snapshot_size,
            vault::CAPACITY
        );
    }
    println!(
        "Credentials: {resident} resident / {total} total (capacity {})",
        librekey_core::state::MAX_CREDENTIALS
    );
    println!("getInfo:");
    println!("  versions: {}", info.versions.join(", "));
    println!(
        "  extensions: {}",
        if info.extensions.is_empty() {
            "-".into()
        } else {
            info.extensions.join(", ")
        }
    );
    match info.aaguid_ascii() {
        Some(text) => println!("  aaguid: {} (\"{}\")", info.aaguid, text),
        None => println!("  aaguid: {}", info.aaguid),
    }
    let options: Vec<String> = info
        .options
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    println!("  options: {}", options.join(" "));
    println!("  maxMsgSize: {}", info.max_msg_size);
    println!("  pinUvAuthProtocols: {:?}", info.pin_uv_auth_protocols);
    println!(
        "  maxCredentialCountInList: {}",
        info.max_credential_count_in_list
    );
    println!("  maxCredentialIdLength: {}", info.max_credential_id_length);
    println!("  transports: {}", info.transports.join(", "));
    println!("  algorithms: {}", info.algorithms.join(", "));
    println!("  minPINLength: {}", info.min_pin_length);
    println!("  firmwareVersion: 0x{:08x}", info.firmware_version);
    println!(
        "  remainingDiscoverableCredentials: {}",
        info.remaining_discoverable_credentials
    );
    Ok(())
}

fn credential_json(index: usize, c: &librekey_core::state::StoredCredential) -> serde_json::Value {
    serde_json::json!({
        "index": index,
        "credentialId": b64url_encode(&c.cred_id),
        "userId": String::from_utf8_lossy(c.user_id()),
        "userName": String::from_utf8_lossy(c.user_name()),
        "userDisplayName": String::from_utf8_lossy(c.user_display()),
        "rpIdHash": hex::encode(c.rp_id_hash),
        "resident": c.is_resident(),
        "credProtect": c.cred_protect(),
        "signCount": c.sign_count,
        "seq": c.seq,
    })
}

fn cmd_list(cli: &Globals, as_json: bool) -> Result<(), Error> {
    let path = vault_file(cli);
    let passphrase = resolve_passphrase(cli)?;
    let device = build_device(&path, passphrase.as_deref(), PresenceArg::Auto)?;
    let state = device.engine().state();
    let creds: Vec<&librekey_core::state::StoredCredential> =
        state.creds[..state.cred_count].iter().collect();

    if as_json {
        let items: Vec<serde_json::Value> = creds
            .iter()
            .enumerate()
            .map(|(i, c)| credential_json(i, c))
            .collect();
        return print_json(&serde_json::json!({ "credentials": items }), false);
    }

    if creds.is_empty() {
        println!("No credentials stored in {}.", path.display());
        return Ok(());
    }
    println!(
        "{:<3} {:<44} {:<16} {:<40} {:<4} {:<4} {:>6} {:>5}",
        "IDX",
        "CREDENTIAL ID (b64url)",
        "USER",
        "RP ID HASH (sha256)",
        "RK",
        "PROT",
        "SIGNS",
        "SEQ"
    );
    for (i, c) in creds.iter().enumerate() {
        let user = if !c.user_name().is_empty() {
            String::from_utf8_lossy(c.user_name()).into_owned()
        } else {
            String::from_utf8_lossy(c.user_id()).into_owned()
        };
        println!(
            "{:<3} {:<44} {:<16} {:<40} {:<4} {:<4} {:>6} {:>5}",
            i,
            b64url_encode(&c.cred_id),
            truncate(&user, 16),
            hex::encode(c.rp_id_hash),
            if c.is_resident() { "yes" } else { "no" },
            c.cred_protect(),
            c.sign_count,
            c.seq,
        );
    }
    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn cmd_remove(cli: &Globals, credential_id: &str) -> Result<(), Error> {
    let id = decode_id(credential_id).map_err(Error::InvalidInput)?;
    let path = vault_file(cli);
    let passphrase = resolve_passphrase(cli)?;
    let mut storage = FileStorage::open(&path, passphrase.as_deref())?;
    let (mut state, large_blob) = librekey_core::state::State::load(&mut storage)
        .map_err(|e| Error::Protocol(format!("cannot load state snapshot: {e:?}")))?;
    let index = state
        .find_by_cred_id(&id)
        .ok_or_else(|| Error::InvalidInput("no credential with that ID in the vault".into()))?;
    let removed = state.creds[index];
    state.remove_credential(index);
    // The vault keeps the large-blob array embedded in the snapshot, so it is
    // written back together with the credential table. A vault without any
    // committed snapshot has none yet; use the default empty array.
    let large_blob = large_blob.unwrap_or_else(librekey_core::state::LargeBlob::fresh);
    state
        .commit(&mut storage, &large_blob)
        .map_err(|e| Error::Protocol(format!("cannot commit state snapshot: {e:?}")))?;
    println!(
        "removed credential {} (user: {})",
        b64url_encode(&removed.cred_id),
        String::from_utf8_lossy(removed.user_name())
    );
    Ok(())
}

fn cmd_reset(cli: &Globals, yes: bool) -> Result<(), Error> {
    if !yes {
        if !std::io::stdin().is_terminal() {
            return Err(Error::InvalidInput(
                "pass --yes to reset in non-interactive mode".into(),
            ));
        }
        eprint!("This wipes every credential in the vault. Continue? [y/N]: ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let answer = line.trim().to_ascii_lowercase();
        if answer != "y" && answer != "yes" {
            println!("aborted");
            return Ok(());
        }
    }
    let path = vault_file(cli);
    let passphrase = resolve_passphrase(cli)?;
    let mut storage = FileStorage::open(&path, passphrase.as_deref())?;
    storage
        .wipe()
        .map_err(|e| Error::Protocol(format!("vault wipe failed: {e:?}")))?;
    println!("authenticator reset: vault wiped ({})", path.display());
    Ok(())
}

// ---------------------------------------------------------------------------
// vault
// ---------------------------------------------------------------------------

fn cmd_vault(cli: &Globals, cmd: VaultCmd) -> Result<(), Error> {
    let path = vault_file(cli);
    match cmd {
        VaultCmd::Status => {
            let status = vault::vault_status(&path)?;
            if !status.exists {
                println!("vault: {} (not created yet)", path.display());
            } else if status.encrypted {
                println!("vault: {}", path.display());
                println!(
                    "  encrypted: yes (AES-256-GCM, PBKDF2-HMAC-SHA256, {} iterations)",
                    status.iterations
                );
                println!(
                    "  snapshot: {} bytes; file: {} bytes",
                    status.snapshot_size, status.file_size
                );
            } else {
                println!("vault: {}", path.display());
                println!("  encrypted: no (development mode)");
                println!(
                    "  snapshot: {} bytes; file: {} bytes",
                    status.snapshot_size, status.file_size
                );
                println!(
                    "  hint: set LIBREPASS_PASSPHRASE for new vaults, or run `librepass vault encrypt`"
                );
            }
        }
        VaultCmd::Encrypt => {
            let status = vault::vault_status(&path)?;
            if !status.exists {
                return Err(Error::InvalidInput(
                    "no vault exists yet; run a command with LIBREPASS_PASSPHRASE set instead"
                        .into(),
                ));
            }
            if status.encrypted {
                return Err(Error::InvalidInput(
                    "vault is already encrypted (the passphrase is fixed at creation)".into(),
                ));
            }
            let passphrase = match &cli.passphrase {
                Some(pw) => pw.clone(),
                None if std::io::stdin().is_terminal() => {
                    let first = rpassword::prompt_password("New vault passphrase: ")?;
                    let second = rpassword::prompt_password("Confirm passphrase: ")?;
                    if first != second {
                        return Err(Error::InvalidInput("passphrases do not match".into()));
                    }
                    first
                }
                None => {
                    return Err(Error::InvalidInput(
                        "a passphrase is required (set LIBREPASS_PASSPHRASE or pass --passphrase)"
                            .into(),
                    ));
                }
            };
            if passphrase.is_empty() {
                return Err(Error::InvalidInput("passphrase must not be empty".into()));
            }
            let mut storage = FileStorage::open(&path, None)?;
            storage.encrypt_with_passphrase(&passphrase)?;
            println!(
                "vault encrypted: {} (PBKDF2-HMAC-SHA256, {DEFAULT_ITERATIONS} iterations, AES-256-GCM)",
                path.display()
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// WebAuthn simulation
// ---------------------------------------------------------------------------

fn cmd_register(cli: &Globals, args: RegisterArgs) -> Result<(), Error> {
    let path = vault_file(cli);
    let passphrase = resolve_passphrase(cli)?;
    maybe_notice_plaintext(&path, passphrase.as_deref())?;
    let mut device = build_device(&path, passphrase.as_deref(), args.presence)?;
    spawn_pin_ui(&device, cli.pin.as_deref());
    if args.uv {
        require_onboard_pin_mode(&device)?;
    }

    let mut opts = RegistrationOptions::new(args.rp_id, args.user_id.into_bytes());
    if let Some(name) = args.rp_name {
        opts.rp_name = name;
    }
    if let Some(name) = args.user_name {
        opts.user_name = name;
    }
    if let Some(display) = args.user_display_name {
        opts.user_display_name = display;
    }
    if let Some(origin) = args.origin {
        opts.origin = origin;
    }
    opts.challenge = decode_challenge(args.challenge)?;
    opts.resident = !args.non_resident;
    opts.cred_protect = args.cred_protect;
    opts.user_verification = args.uv;

    // A real RP sends the user's existing credentials for this RP as the
    // excludeList so the authenticator refuses to register a duplicate.
    if !args.no_exclude {
        let rp_hash = librekey_core::crypto::sha256(opts.rp_id.as_bytes());
        let state = device.engine().state();
        for c in &state.creds[..state.cred_count] {
            if c.rp_id_hash == rp_hash && c.user_id() == opts.user_id.as_slice() {
                opts.exclude_credentials.push(c.cred_id.to_vec());
            }
        }
    }

    let registration = webauthn::register(&mut device, &opts)?;
    print_json(&registration.to_json_value(), args.compact)
}

fn cmd_login(cli: &Globals, args: LoginArgs) -> Result<(), Error> {
    let path = vault_file(cli);
    let passphrase = resolve_passphrase(cli)?;
    let mut device = build_device(&path, passphrase.as_deref(), args.presence)?;
    spawn_pin_ui(&device, cli.pin.as_deref());
    if args.uv {
        require_onboard_pin_mode(&device)?;
    }

    let mut opts = AssertionOptions::new(args.rp_id);
    if let Some(origin) = args.origin {
        opts.origin = origin;
    }
    opts.challenge = decode_challenge(args.challenge)?;
    opts.user_verification = args.uv;
    if !args.credential_ids.is_empty() {
        let mut ids = Vec::with_capacity(args.credential_ids.len());
        for raw in &args.credential_ids {
            ids.push(decode_id(raw).map_err(Error::InvalidInput)?);
        }
        opts.allow_credentials = Some(ids);
    }

    if args.all {
        let assertions = webauthn::login_all(&mut device, &opts)?;
        let credentials: Vec<serde_json::Value> =
            assertions.iter().map(|a| a.to_json_value()).collect();
        return print_json(
            &serde_json::json!({ "credentials": credentials }),
            args.compact,
        );
    }
    let assertion = webauthn::login(&mut device, &opts)?;
    print_json(&assertion.to_json_value(), args.compact)
}

fn json_b64_field(obj: &serde_json::Value, field: &str) -> Result<Vec<u8>, Error> {
    let raw = obj
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::InvalidInput(format!("assertion JSON missing response.{field}")))?;
    b64url_decode(raw)
        .map_err(|e| Error::InvalidInput(format!("response.{field} is not base64url: {e}")))
}

fn decode_expected_challenge(arg: &Option<String>) -> Result<Option<Vec<u8>>, Error> {
    match arg {
        Some(raw) => b64url_decode(raw)
            .map(Some)
            .map_err(|e| Error::InvalidInput(format!("invalid --challenge (base64url): {e}"))),
        None => Ok(None),
    }
}

fn cmd_verify_assertion(args: VerifyArgs) -> Result<(), Error> {
    let bytes = std::fs::read(&args.assertion)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    let response = value
        .get("response")
        .ok_or_else(|| Error::InvalidInput("assertion JSON has no response object".into()))?;
    let client_data_json = json_b64_field(response, "clientDataJSON")?;
    let authenticator_data = json_b64_field(response, "authenticatorData")?;
    let signature = json_b64_field(response, "signature")?;
    let cose_key = b64url_decode(&args.cose_key)
        .map_err(|e| Error::InvalidInput(format!("invalid --cose-key: {e}")))?;

    let challenge = decode_expected_challenge(&args.challenge)?;
    let mut expected = AssertionExpectation::new(&args.rp_id)
        .require_uv(args.require_uv)
        .last_sign_count(args.last_sign_count);
    if let Some(origin) = &args.origin {
        expected = expected.origin(origin);
    }
    if let Some(challenge) = &challenge {
        expected = expected.challenge(challenge);
    }

    let verified = webauthn::verify_assertion_expected(
        &client_data_json,
        &authenticator_data,
        &signature,
        &cose_key,
        &expected,
    )?;
    println!("{}", serde_json::to_string_pretty(&verified)?);
    Ok(())
}

fn cmd_verify_registration(args: VerifyRegistrationArgs) -> Result<(), Error> {
    let bytes = std::fs::read(&args.registration)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    let response = value
        .get("response")
        .ok_or_else(|| Error::InvalidInput("registration JSON has no response object".into()))?;
    let client_data_json = json_b64_field(response, "clientDataJSON")?;
    let attestation_object = json_b64_field(response, "attestationObject")?;

    let challenge = decode_expected_challenge(&args.challenge)?;
    let mut expected = RegistrationExpectation::new(&args.rp_id).require_uv(args.require_uv);
    if let Some(origin) = &args.origin {
        expected = expected.origin(origin);
    }
    if let Some(challenge) = &challenge {
        expected = expected.challenge(challenge);
    }

    let verified =
        webauthn::verify_registration(&client_data_json, &attestation_object, &expected)?;
    println!("{}", serde_json::to_string_pretty(&verified)?);
    Ok(())
}

// ---------------------------------------------------------------------------
// pin
// ---------------------------------------------------------------------------

const PIN_RETRIES_MAX: u8 = 8;

fn cmd_pin(cli: &Globals, cmd: PinCmd) -> Result<(), Error> {
    let path = vault_file(cli);
    let passphrase = resolve_passphrase(cli)?;
    match cmd {
        PinCmd::Status => {
            let mut device = build_device(&path, passphrase.as_deref(), PresenceArg::Auto)?;
            let info = DeviceInfo::parse(&device.get_info()?)?;
            let state = device.engine().state();
            println!("PIN set: {}", if state.pin_set { "yes" } else { "no" });
            println!(
                "UV mode: {}",
                if state.uv_internal() {
                    "onboard PIN (internal; entered on the device/terminal)"
                } else {
                    "clientPIN (browser PIN/UV auth protocol)"
                }
            );
            if state.pin_set {
                println!("Retries left: {} / {}", state.pin_retries, PIN_RETRIES_MAX);
            }
            let client_pin = info.options.get("clientPin").copied().unwrap_or(false);
            println!("getInfo clientPin option: {client_pin}");
            println!(
                "getInfo pinUvAuthProtocols: {:?}",
                info.pin_uv_auth_protocols
            );
            println!("getInfo minPINLength: {}", info.min_pin_length);
            Ok(())
        }
        PinCmd::Onboard => {
            let mut device = build_device(&path, passphrase.as_deref(), PresenceArg::Auto)?;
            let already = device.engine().state().uv_internal();
            device
                .engine_mut()
                .set_uv_mode(true)
                .map_err(|e| Error::Protocol(format!("cannot enable onboard PIN mode: {e:?}")))?;
            if already {
                println!("vault is already in onboard PIN mode");
            } else {
                println!(
                    "onboard PIN mode enabled: the first `register --uv` provisions the PIN \
                     (use --pin or LIBREPASS_PIN for non-interactive runs)"
                );
            }
            Ok(())
        }
        PinCmd::Client => {
            let mut device = build_device(&path, passphrase.as_deref(), PresenceArg::Auto)?;
            let already = !device.engine().state().uv_internal();
            device
                .engine_mut()
                .set_uv_mode(false)
                .map_err(|e| Error::Protocol(format!("cannot enable clientPIN mode: {e:?}")))?;
            if already {
                println!("vault is already in clientPIN mode");
            } else {
                println!(
                    "clientPIN mode enabled (browser PIN/UV auth protocol; onboard PIN prompts are disabled)"
                );
            }
            Ok(())
        }
        PinCmd::Change => {
            if cli.pin.is_some() {
                return Err(Error::InvalidInput(
                    "`pin change` prompts for the current and new PIN separately; \
                     unset LIBREPASS_PIN and run it interactively"
                        .into(),
                ));
            }
            let mut device = build_device(&path, passphrase.as_deref(), PresenceArg::Auto)?;
            spawn_pin_ui(&device, None);
            let now = device.now_ms();
            device
                .engine_mut()
                .start_change_pin(now)
                .map_err(|e| Error::Protocol(format!("cannot change PIN: {e:?}")))?;
            let deadline = Instant::now() + Duration::from_secs(120);
            loop {
                device.poll();
                if let Some(result) = device.engine_mut().take_change_pin_result() {
                    match result {
                        Ok(()) => {
                            println!("onboard PIN changed");
                            return Ok(());
                        }
                        Err(e) => {
                            return Err(Error::Protocol(format!("PIN change failed: {e:?}")));
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(Error::Protocol("PIN change timed out".into()));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn cmd_demo() -> Result<(), Error> {
    let dir = tempfile::tempdir()?;
    let path = config::vault_path(dir.path());
    let mut device = Device::open(&path, None, PresenceMode::Auto)?;
    println!("== librepass demo (temporary vault: {}) ==", path.display());

    let info = DeviceInfo::parse(&device.get_info()?)?;
    println!(
        "1. getInfo: versions=[{}] aaguid={} maxMsgSize={}",
        info.versions.join(", "),
        info.aaguid_ascii().unwrap_or_else(|| info.aaguid.clone()),
        info.max_msg_size
    );

    let mut reg_opts = RegistrationOptions::new("example.com", b"demo-user-1".to_vec());
    reg_opts.user_name = "demo".into();
    reg_opts.user_display_name = "LibrePass Demo".into();
    let registration = webauthn::register(&mut device, &reg_opts)?;
    println!(
        "2. makeCredential: rp=example.com credentialId={} ({} bytes) fmt={}",
        b64url_encode(&registration.credential_id),
        registration.credential_id.len(),
        registration.fmt
    );

    let login_opts = AssertionOptions::new("example.com");
    let assertion = webauthn::login(&mut device, &login_opts)?;
    println!(
        "3. getAssertion: credentialId={} signCount={} userHandle={:?}",
        b64url_encode(&assertion.credential_id),
        assertion.sign_count,
        assertion
            .user_handle
            .as_deref()
            .map(String::from_utf8_lossy)
    );

    let verified = webauthn::verify_assertion(
        "example.com",
        &assertion.client_data_json,
        &assertion.authenticator_data,
        &assertion.signature,
        &registration.public_key_cose,
    )?;
    println!(
        "4. verify: ES256 assertion signature OK (UP={}, UV={}, signCount={})",
        verified.user_present, verified.user_verified, verified.sign_count
    );

    let state = device.engine().state();
    let resident = state.creds[..state.cred_count]
        .iter()
        .filter(|c| c.is_resident())
        .count();
    println!(
        "5. stored credentials: {resident} resident / {} total (vault: {} bytes)",
        state.cred_count,
        dir.path()
            .join(config::VAULT_FILE_NAME)
            .metadata()
            .map(|m| m.len())
            .unwrap_or(0)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// run / doctor
// ---------------------------------------------------------------------------

fn cmd_run(cli: &Globals, args: RunArgs) -> Result<(), Error> {
    let path = vault_file(cli);
    let passphrase = resolve_passphrase(cli)?;
    maybe_notice_plaintext(&path, passphrase.as_deref())?;
    let mode = args.presence.to_mode();

    let shutdown = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&shutdown);
        ctrlc::set_handler(move || flag.store(true, Ordering::SeqCst))
            .map_err(|e| Error::Protocol(format!("cannot install Ctrl-C handler: {e}")))?;
    }

    let mut device = Device::open(&path, passphrase.as_deref(), mode)?;
    if mode == PresenceMode::Interactive {
        spawn_stdin_presence(device.platform().signal());
    }
    spawn_pin_ui(&device, cli.pin.as_deref());

    match args.transport {
        TransportArg::Tcp => {
            let listener = tcp::bind(&args.listen)?;
            let local = listener.local_addr()?;
            println!(
                "librepass daemon ready: CTAPHID over tcp://{local} (64-byte report frames), presence={:?}",
                mode
            );
            let device = Arc::new(Mutex::new(device));
            tcp::serve(device, listener, shutdown)?;
            println!("librepass daemon stopped");
        }
        TransportArg::Hid => {
            let mut hid_device = hid::open().map_err(|e| {
                Error::Unsupported(format!(
                    "virtual HID unavailable: {e}\nHint: on Linux install packaging/linux/70-librepass.rules \
                     (then `udevadm control --reload-rules && udevadm trigger`) so your user can open \
                     /dev/uhid and the resulting /dev/hidraw* node; otherwise use \
                     `librepass run --transport tcp --listen 127.0.0.1:3210` or the `register`/`login` \
                     simulation commands."
                ))
            })?;
            println!(
                "librepass daemon ready: virtual FIDO HID device ({}), presence={:?}; Ctrl-C to stop",
                hid_device.backend_name(),
                mode
            );
            hid::run(&mut device, &mut *hid_device, &shutdown)?;
            println!("librepass daemon stopped");
        }
    }
    Ok(())
}

fn cmd_doctor(cli: &Globals) -> Result<(), Error> {
    let dir = data_dir(cli);
    let path = config::vault_path(&dir);

    println!("LibrePass doctor");
    println!(
        "  platform: {} ({})",
        config::platform_name(),
        std::env::consts::ARCH
    );
    println!("  data dir: {}", dir.display());

    let writable = match std::fs::create_dir_all(&dir) {
        Ok(()) => {
            let probe = dir.join(".librepass-doctor-probe");
            let ok = std::fs::write(&probe, b"ok").is_ok() && std::fs::remove_file(&probe).is_ok();
            ok
        }
        Err(_) => false,
    };
    println!(
        "  data dir writable: {}",
        if writable { "yes" } else { "NO" }
    );

    match vault::vault_status(&path) {
        Ok(status) if !status.exists => println!("  vault: {} (not created yet)", path.display()),
        Ok(status) if status.encrypted => println!(
            "  vault: {} (encrypted, {} iterations, {} bytes)",
            path.display(),
            status.iterations,
            status.file_size
        ),
        Ok(status) => println!(
            "  vault: {} (unencrypted, {} bytes)",
            path.display(),
            status.file_size
        ),
        Err(e) => println!("  vault: {} (unreadable: {e})", path.display()),
    }

    match hid::probe() {
        Ok(name) => println!("  virtual HID: working — {name}"),
        Err(reason) => println!("  virtual HID: unavailable — {reason}"),
    }
    println!("  tcp transport: available (librepass run --transport tcp)");

    // Opening a plaintext vault proves the storage layer works end-to-end.
    let passphrase = resolve_passphrase(cli)?;
    match build_device(&path, passphrase.as_deref(), PresenceArg::Auto) {
        Ok(mut device) => {
            let info = DeviceInfo::parse(&device.get_info()?)?;
            let state = device.engine().state();
            println!(
                "  protocol stack: OK — getInfo versions=[{}], {} credential(s) stored",
                info.versions.join(", "),
                state.cred_count
            );
        }
        Err(e) => println!("  protocol stack: FAILED — {e}"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Items vault (`librepass items ...`): passwords / notes / cards / TOTP
// ---------------------------------------------------------------------------

#[cfg(feature = "items")]
fn map_items_err(e: librepass_vault::Error) -> Error {
    Error::InvalidInput(e.to_string())
}

#[cfg(feature = "items")]
fn items_file(cli: &Globals, file: Option<&Path>) -> PathBuf {
    match file {
        Some(p) => p.to_path_buf(),
        None => config::items_vault_path(&data_dir(cli)),
    }
}

#[cfg(feature = "items")]
fn items_passphrase(cli: &Globals, creating: bool) -> Result<String, Error> {
    if let Some(pw) = &cli.passphrase {
        return Ok(pw.clone());
    }
    if std::io::stdin().is_terminal() {
        let prompt = if creating {
            "New items vault passphrase: "
        } else {
            "Items vault passphrase: "
        };
        let pw = rpassword::prompt_password(prompt)?;
        if pw.is_empty() {
            return Err(Error::InvalidInput("empty passphrase".into()));
        }
        return Ok(pw);
    }
    Err(Error::InvalidInput(
        "items vault passphrase required (set LIBREPASS_PASSPHRASE or --passphrase)".into(),
    ))
}

#[cfg(feature = "items")]
fn items_open(cli: &Globals, file: &Path) -> Result<librepass_vault::Vault, Error> {
    if !file.exists() {
        return Err(Error::InvalidInput(format!(
            "items vault {} does not exist (run `librepass items init` first)",
            file.display()
        )));
    }
    let pw = items_passphrase(cli, false)?;
    librepass_vault::Vault::open(file, &pw).map_err(map_items_err)
}

#[cfg(feature = "items")]
fn cmd_items(cli: &Globals, file: Option<PathBuf>, cmd: ItemsCmd) -> Result<(), Error> {
    use librepass_vault::model::{FieldKind, Item};
    use librepass_vault::search::Filter;

    if let ItemsCmd::Gen {
        length,
        no_symbols,
        no_ambiguous,
    } = cmd
    {
        let pw = librepass_vault::password::generate_password(length, !no_symbols, no_ambiguous)
            .map_err(map_items_err)?;
        println!("{pw}");
        return Ok(());
    }

    let path = items_file(cli, file.as_deref());
    match cmd {
        ItemsCmd::Gen { .. } => unreachable!(),
        ItemsCmd::Init => {
            if path.exists() {
                return Err(Error::InvalidInput(format!(
                    "items vault {} already exists",
                    path.display()
                )));
            }
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let pw = items_passphrase(cli, true)?;
            librepass_vault::Vault::create(&path, &pw).map_err(map_items_err)?;
            eprintln!("created items vault at {}", path.display());
        }
        ItemsCmd::Ls {
            json,
            query,
            template,
            favorite,
        } => {
            let vault = items_open(cli, &path)?;
            let mut items = vault
                .items(&Filter {
                    query,
                    template_id: template,
                    favorite_only: favorite,
                })
                .map_err(map_items_err)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("(no items)");
            } else {
                for it in &mut items {
                    let id = it.id.unwrap_or_default();
                    let star = if it.favorite { "*" } else { " " };
                    let summary = it
                        .fields
                        .iter()
                        .find(|f| f.kind == FieldKind::Text && !f.value.is_empty())
                        .map(|f| f.value.clone())
                        .unwrap_or_default();
                    println!(
                        "{id:>3} {star} [{}] {}  {}",
                        it.template_id, it.title, summary
                    );
                }
            }
        }
        ItemsCmd::Get { id, field, json } => {
            let vault = items_open(cli, &path)?;
            let item = vault
                .get(id)
                .map_err(map_items_err)?
                .ok_or_else(|| Error::InvalidInput(format!("item {id} not found")))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&item)?);
            } else if let Some(name) = field {
                let value = if name == "totp" {
                    item.totp_value()
                        .map(librepass_vault::totp::current_totp)
                        .transpose()
                        .map_err(map_items_err)?
                        .map(|c| c.to_string())
                } else {
                    None
                }
                .or_else(|| item.field_value(&name).map(str::to_string))
                .ok_or_else(|| Error::InvalidInput(format!("field '{name}' not found")))?;
                println!("{value}");
            } else {
                println!("{} [{}]", item.title, item.template_id);
                for f in &item.fields {
                    let v = if f.kind == FieldKind::Totp && !f.value.is_empty() {
                        librepass_vault::totp::current_totp(&f.value)
                            .unwrap_or_else(|_| "(invalid totp secret)".into())
                    } else if f.kind == FieldKind::Secret {
                        "••••••".to_string()
                    } else {
                        f.value.clone()
                    };
                    println!("  {}: {v}", f.name);
                }
            }
        }
        ItemsCmd::Otp { id } => {
            let vault = items_open(cli, &path)?;
            let item = vault
                .get(id)
                .map_err(map_items_err)?
                .ok_or_else(|| Error::InvalidInput(format!("item {id} not found")))?;
            let secret = item
                .totp_value()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Error::InvalidInput(format!("item {id} has no TOTP secret")))?;
            let code = librepass_vault::totp::current_totp(secret).map_err(map_items_err)?;
            println!("{code}");
        }
        ItemsCmd::Add {
            title,
            template,
            set,
            gen_password,
            otpauth,
            favorite,
        } => {
            let vault = items_open(cli, &path)?;
            let mut fields = librepass_vault::model::instantiate_template(&template)
                .ok_or_else(|| {
                    Error::InvalidInput(format!(
                        "unknown template '{template}' (built-ins: password, note, card, wifi, bank, ssh, identity, email)"
                    ))
                })?;
            for pair in &set {
                let (k, v) = pair.split_once('=').ok_or_else(|| {
                    Error::InvalidInput(format!("--set expects name=value, got '{pair}'"))
                })?;
                match fields.iter_mut().find(|f| f.name == k) {
                    Some(f) => f.value = v.to_string(),
                    None => fields.push(librepass_vault::model::Field {
                        name: k.to_string(),
                        value: v.to_string(),
                        kind: FieldKind::Text,
                        protected: false,
                    }),
                }
            }
            if let Some(len) = gen_password {
                let f = fields
                    .iter_mut()
                    .find(|f| f.name == "password" && f.kind == FieldKind::Secret)
                    .ok_or_else(|| {
                        Error::InvalidInput(
                            "--gen-password needs a template with a password Secret field".into(),
                        )
                    })?;
                f.value = librepass_vault::password::generate_password(len, true, false)
                    .map_err(map_items_err)?;
            }
            if let Some(src) = otpauth {
                let secret =
                    librepass_vault::otpauth::resolve_totp_secret(&src).map_err(map_items_err)?;
                match fields.iter_mut().find(|f| f.kind == FieldKind::Totp) {
                    Some(f) => f.value = secret,
                    None => fields.push(librepass_vault::model::Field {
                        name: "totp".into(),
                        value: secret,
                        kind: FieldKind::Totp,
                        protected: true,
                    }),
                }
            }
            let mut item = Item {
                id: None,
                template_id: template,
                title,
                fields,
                favorite,
                created_at: 0,
                updated_at: 0,
            };
            let id = vault.insert(&mut item).map_err(map_items_err)?;
            eprintln!("added item {id}: {}", item.title);
            if let Some(secret) = item.totp_value()
                && let Ok(code) = librepass_vault::totp::current_totp(secret)
            {
                eprintln!("totp: {code}");
            }
        }
        ItemsCmd::Rm { id } => {
            let vault = items_open(cli, &path)?;
            vault.delete(id).map_err(map_items_err)?;
            eprintln!("removed item {id}");
        }
        ItemsCmd::Export { output } => {
            let vault = items_open(cli, &path)?;
            let json = vault.export_json().map_err(map_items_err)?;
            match output {
                Some(p) => {
                    std::fs::write(&p, json.as_bytes())?;
                    eprintln!("exported items to {}", p.display());
                }
                None => println!("{json}"),
            }
        }
        ItemsCmd::Import { input } => {
            let vault = items_open(cli, &path)?;
            let json = match input {
                Some(p) => std::fs::read_to_string(&p)?,
                None => {
                    let mut s = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
                    s
                }
            };
            let res = vault.import_json(&json).map_err(map_items_err)?;
            eprintln!("imported {} item(s), {} failed", res.ok, res.fail);
        }
    }
    Ok(())
}
