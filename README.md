# LibrePass

**A software passkey / FIDO2 authenticator simulator in Rust for Linux, macOS and Windows.**

LibrePass is the desktop sibling of [LibreKey](../librekey), the open hardware
FIDO2 security key. It reuses LibreKey's portable FIDO2/CTAP2 protocol core
(`librekey-core`) and supplies everything a physical token normally provides on
the host side: credential storage, user-presence confirmation, WebAuthn
ceremony helpers and host-side transports.

```
┌──────────────────────────── librepass-cli ────────────────────────────┐
│  register   login   verify-assertion   list   info   run   demo       │
└───────────────────────────────┬───────────────────────────────────────┘
                                │  librepass-core
                ┌───────────────┴────────────────┐
                │   webauthn (register/login/…)  │
                │   info (getInfo parsing)        │
                │   device::Device                 │── CTAPHID framing
                └───────────────┬────────────────┘
        ┌───────────────────────┼────────────────────────┐
        │                       │                        │
  vault::FileStorage     platform::DesktopPlatform   transport: tcp / hid
  (AES-256-GCM vault)    (PresenceMode Auto/Ask/Deny) (TCP bridge, uhid, IOHIDUserDevice)
        │                       │
        └───────────────┬───────┘
                        ▼
            librekey-core (from ../librekey)
     CTAP2: getInfo, makeCredential, getAssertion/getNextAssertion,
            clientPIN, credProtect, reset; CTAPHID link + Router; State snapshot
```

## Features

- **Full CTAP2 / WebAuthn passkey simulation** on top of `librekey-core`:
  discoverable (resident) credentials, non-resident credentials, `excludeList`,
  `credProtect` levels 1–3, ES256 signatures and browser-shaped
  `PublicKeyCredential` JSON.
- **Encrypted vault** — the authenticator snapshot is persisted in a single
  file protected with AES-256-GCM; the key is derived from a passphrase with
  PBKDF2-HMAC-SHA256 (100 000 iterations by default). Commits are atomic
  (`tmp → fsync → rename`) with a fresh nonce every time.
- **Presence policies** — `auto` (hands-free simulation), `ask` (terminal
  prompt; Enter approves, `no` cancels) and `deny` (always refuse).
- **Long-running transports** —
  - `tcp`: CTAPHID over TCP with raw 64-byte report frames, works on every OS.
  - `hid`: a user-space virtual FIDO HID device (usage page `0xF1D0`, 64-byte
    IN/OUT reports, VID `0x1209` / PID `0x0003`): Linux `/dev/uhid`, macOS
    `IOHIDUserDevice`, Windows via TCP fallback (see [platforms](docs/platforms.md)).
- **Offline management** — list, inspect and remove credentials, encrypt an
  existing plaintext vault, reset (wipe) the vault.

## Quick start

Requires Rust 1.85+ (edition 2024) and a sibling checkout at `../librekey`.

```sh
cargo build --release

# 1. Self-contained register -> login -> verify demo on a temporary vault
cargo run -p librepass-cli -- demo

# 2. Simulated WebAuthn registration / authentication (JSON on stdout)
export LIBREPASS_PASSPHRASE='correct horse battery staple'
librepass register --rp-id example.com --user-id alice --rp-name Example > reg.json
librepass login --rp-id example.com > login.json
librepass verify-assertion --rp-id example.com \
    --cose-key "$(jq -r .publicKeyCose reg.json)" --assertion login.json

# 3. Inspect the vault
librepass list
librepass info
librepass vault status
librepass doctor

# 4. Persistent daemon over TCP (works on Linux, macOS and Windows)
librepass run --transport tcp --listen 127.0.0.1:3210 --presence ask
```

`register` and `login` print standard WebAuthn JSON
(`id`, `rawId`, `type`, `response.clientDataJSON`, … plus `publicKeyCose` for
registrations), so the output can be verified with any RP library such as
SimpleWebAuthn, py_webauthn or webauthn-rs.

## CLI reference

| Command | Description |
|---------|-------------|
| `info [--json]` | Show `getInfo`, vault status and platform capabilities |
| `list [--json]` | List stored credentials (RK flag, credProtect level, sign counters) |
| `remove <credential-id>` | Delete one credential (hex or base64url) |
| `reset [--yes]` | Wipe the vault and reset the authenticator |
| `vault status` / `vault encrypt` | Inspect the vault / encrypt a plaintext vault |
| `register …` | Simulate `navigator.credentials.create()` (makeCredential) |
| `login …` | Simulate `navigator.credentials.get()` (getAssertion) |
| `verify-assertion …` | Verify a login assertion against the COSE key |
| `demo` | Register → login → verify on a temporary vault |
| `run [--transport hid\|tcp] [--listen addr] [--presence ask\|auto\|deny]` | Run the authenticator daemon |
| `doctor` | Check data dir, vault and virtual HID availability |

Global options: `--data-dir DIR` (env `LIBREPASS_DATA_DIR`) and
`--passphrase PW` (env `LIBREPASS_PASSPHRASE`). When the vault is encrypted and
no passphrase is supplied, the CLI prompts on a terminal.

Default vault locations:

| OS | Path |
|----|------|
| Linux | `$XDG_DATA_HOME/librepass/vault.dat` or `~/.local/share/librepass/vault.dat` |
| macOS | `~/Library/Application Support/librepass/vault.dat` |
| Windows | `%APPDATA%\librepass\vault.dat` |

## Library use

```rust
use librepass_core::{Device, PresenceMode};
use librepass_core::webauthn::{register, login, verify_assertion, RegistrationOptions, AssertionOptions};

let mut device = Device::open("vault.dat".as_ref(), Some("passphrase"), PresenceMode::Auto)?;
let reg = register(&mut device, &RegistrationOptions::new("example.com", "alice"))?;
let assertion = login(&mut device, &AssertionOptions::new("example.com"))?;
verify_assertion("example.com", &assertion.client_data_json,
    &assertion.authenticator_data, &assertion.signature, &reg.public_key_cose)?;
```

## Testing

```sh
cargo test --workspace
# Cross-platform type checks (no linker needed)
cargo check --workspace --all-targets --target x86_64-unknown-linux-gnu
cargo check --workspace --all-targets --target x86_64-pc-windows-msvc
cargo check --workspace --all-targets --target x86_64-pc-windows-gnu
```

The test suite covers vault encryption/tamper detection/atomicity, the
register → login → verify flow, persistence across restarts, credProtect,
presence policies and the TCP transport (including an interactive
makeCredential with a confirmation prompt).

## Documentation

- [docs/architecture.md](docs/architecture.md) — crates, modules, vault format, CTAPHID framing
- [docs/platforms.md](docs/platforms.md) — Linux / macOS / Windows transport support
- [docs/roadmap.md](docs/roadmap.md) — known limitations and next steps

## License

MIT OR Apache-2.0