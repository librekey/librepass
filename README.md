# LibrePass

**A software passkey / FIDO2 authenticator simulator in Rust for Linux, macOS and Windows.**

LibrePass is the desktop sibling of [LibreKey](../librekey), the open hardware
FIDO2 security key. It reuses LibreKey's portable FIDO2/CTAP2 protocol core
(`librekey-core`) and supplies everything a physical token normally provides on
the host side: credential storage, user-presence confirmation, WebAuthn
ceremony helpers and host-side transports. It ships three front-ends: a scriptable CLI (`librepass`), the product
desktop app (`librepass-desktop`, a passkey vault with browser approval
prompts) and a GPUI developer simulator (`librepass-sim`) that looks and
behaves like the hardware token — virtual keypad, 128×64 OLED and LED.
All GUI front-ends share the same authenticator runtime (`librepass-runtime`).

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

- **Full CTAP2 / WebAuthn passkey simulation** on top of `librekey-core`
  (CTAP 2.1: `FIDO_2_1`/`FIDO_2_0`, packed self-attestation, PinUvAuthToken,
  largeBlobs, authenticatorConfig, hmac-secret, credBlob, largeBlobKey,
  minPinLength): up to 8 discoverable (resident) credentials, non-resident
  credentials, `excludeList`, `credProtect` levels 1–3, ES256 signatures,
  global signature counter for discoverable credentials (per-credential for
  non-resident) and browser-shaped `PublicKeyCredential` JSON.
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
- **Browser extension WebAuthn bridge (macOS / Windows / Linux)** — a
  Manifest V3 extension (`extensions/chrome`) plus native-messaging helper
  (`librepass-bridge`) intercepts `navigator.credentials.create/get` on web
  pages and forwards the ceremony either over the TCP bridge to LibrePass or
  **directly to a BLE LibreKey board** (route 2: scan → connect → Just Works
  pairing without a passkey → CTAP2 over FIDO BLE `MSG` frames). Real web
  pages complete normal WebAuthn registration / sign-in (RP server verifies
  the JSON) without needing a virtual HID device, Apple's virtual-HID
  entitlement or a signed Windows driver. See
  [extensions/chrome/README.md](extensions/chrome/README.md).
- **Offline management** — list, inspect and remove credentials, encrypt an
  existing plaintext vault, reset (wipe) the vault.
- **Personal items vault (`items.zkv`)** — encrypted password/note/card/TOTP
  manager integrated from [zkv](https://github.com/Liangdi/zkv) (`.zkv` format
  compatible, Argon2id + XChaCha20-Poly1305, FTS5 search, 8 templates, live
  TOTP codes, CSPRNG password generator, JSON export/import). Exposed as the
  desktop app's 保险箱 page and the CLI's `items` subcommands; see
  [docs/design/vault-integration.md](docs/design/vault-integration.md).
- **LibreKey hardware companion (硬件设备 page)** — host-side tooling for the
  sibling LibreKey boards inside `librepass-desktop` (backed by the
  `librepass-hardware` crate): the flashing engines are linked in as library
  crates (`probe-rs` 0.32 for CH32V203 / STM32F411 / RP2040 over ST-Link /
  WCH-Link / CMSIS-DAP / J-Link and `espflash` 4.7 for the six ESP32 RISC-V
  variants), so no external `probe-rs` / `espflash` / `wlink` binaries are
  needed; discovers built firmware ELFs for all nine targets in the
  `../librekey` checkout (`dist/librekey-*` packages first, then
  `target/<triple>/release`), flashes a selected board in-process with streamed
  progress, lists attached USB debug probes, and tails a serial console
  (`serialport`, USB Serial/JTAG or UART0) for bring-up.
- **Desktop passkey simulator (`librepass-sim`)** — GPUI app (via `gpui-kit`)
  emulating the LibreKey board: 4×3 keypad, 128×64 SSD1306-style OLED, status
  LED, long-press menu, PIN entry with retries, plus a console for
  register / sign-in / change-PIN and a live activity log. Supports onboard PIN
  (`uv`) prompts end to end and can expose the same device over the TCP bridge
  or, with `--hid` (Linux `/dev/uhid`, the default on Linux), as a real virtual
  FIDO HID device that Chrome and libfido2 recognise as a security key. Lives
  in the system tray: closing the window hides it and the authenticator keeps
  running in the background until *Quit LibrePass*.

## LibrePass Desktop (`librepass-desktop`)

The product GUI (design: [docs/design/product-gui.md](docs/design/product-gui.md)):
a three-column window with sidebar (概览 / 通行密钥 / 保险箱 / 活动记录 / 安全 / 硬件设备 / 设置),
searchable passkey list, detail panel (credential ID with copy, ES256,
resident/device-bound, credProtect, sign counter, delete with confirmation),
status bar (vault unlocked, security-key transport, TCP bridge), activity
log, security page (PIN scheme, Change PIN for onboard PIN mode) and settings.
The 保险箱 page opens `items.zkv` next to `vault.dat` with the same master
passphrase (auto-unlock/create at startup when `--passphrase` /
`LIBREPASS_PASSPHRASE` is set, otherwise an unlock card is shown): FTS search
and template filters, item detail with masked secrets / reveal / copy (20 s
clipboard auto-clear) / live TOTP countdown, favorite, delete confirmation,
template picker and editor with a 20-character password generator
(`n` new, `/` search, Tab switches inputs, Enter saves, Esc cancels).
The 硬件设备 page is the LibreKey companion: it shows the LibreKey checkout
path (default sibling `../librekey`, override with `--librekey-root PATH` or
`LIBREKEY_ROOT`), the embedded flashing engines (`probe-rs` 0.32 / `espflash`
4.7, compiled in — nothing to install) and USB debug probes currently attached,
the nine firmware targets (CH32V203, ESP32-C2/C3/C5/C6/C61/H2, STM32F411,
RP2040) with their built ELF size/age, a 烧录 button with live progress and
cancel, and a scrollable serial-port picker (fixed 115200 baud, set by the
firmware) with a line console for
ESP32 bring-up. CH32V203 / STM32F411 / RP2040 flash through an in-process
`probe-rs` session (download + verify + reset; WCH-Link is supported natively);
the six ESP32 variants flash through in-process `espflash` (image built with
the librekey partition table, verified and reset). No probe or board is
required to open the page. A 诊断与验收 card adds chip info read over the
debug probe (target, cores, core status, factory UID), a five-item bring-up
checklist (artifact, flash result, USB enumeration via `nusb`, chip/serial
evidence, manual board-function confirmation) and a one-click Markdown report.
A 构建固件 button runs the checkout's `cargo build` in the background with
streamed output, cancellation, auto refresh of the artifact list, and a
构建日志 console. A sidebar 环境自检 card checks the checkout version/commit, the
Rust toolchain (`PATH` and `~/.cargo/bin`), the four required build targets
and the ESP32 partition table, with a copyable `rustup target add ...` fix and
an environment section in the copied acceptance report. The 认证器管理 card
talks CTAPHID over USB HID (`hidapi`) to LibreKey boards: it lists FIDO HID
devices, reads GetInfo + PIN retries, sets/changes the PIN, toggles alwaysUv
and sets the minimum PIN length (4–63, optional force-change) through
clientPIN / PIN-UV Auth Protocol 1 and authenticatorConfig. The BLE 配对 card scans and
connects the ESP32 FIDO BLE GATT service (`0xFFFD`) through the system
Bluetooth adapter (`btleplug`): scan for `LibreKey-*` devices, connect,
subscribe to `fidoStatus` and verify the encrypted link with a FIDO `PING`
(OS pairing runs on first authenticated access; current firmware pairs with
Just Works so no pairing code is needed, and the serial-console passkey field
only appears for legacy KeyboardOnly firmware that prompts for a 6-digit
code). It also tracks the 60-second BOOT
discovery window from the serial console (auto-starting the scan) and can read
the authenticator status (GetInfo + PIN retries) over the verified BLE link.
Browser WebAuthn requests arrive through the virtual HID (Linux, tried by
default) or `--tcp` and appear as centered approval / PIN-entry modals driven
by the same `PresenceSignal`; closing the window hides it to the tray while
the authenticator keeps running.

```sh
export LIBREPASS_PASSPHRASE='correct horse battery staple'
just desktop              # product GUI (Linux auto-exposes /dev/uhid)
just desktop-tcp 3210     # + CTAPHID-over-TCP bridge
just desktop-hid          # force virtual HID (Linux, fails if unavailable)
just desktop-fresh        # isolated temporary vault
```

Flags: `--vault PATH`, `--items-vault PATH` (defaults to `items.zkv` next to
the passkey vault), `--librekey-root PATH` (or `LIBREKEY_ROOT`; defaults to
`../librekey`), `--passphrase PW` (or `LIBREPASS_PASSPHRASE`),
`--client-pin` (keep clientPIN mode instead of onboard PIN), `--tcp HOST:PORT`,
`--hid`, `--no-hid`.

## Browser extension (`extensions/chrome` + `librepass-bridge`)

`extensions/chrome` is a Chrome/Edge MV3 extension that lets ordinary web
pages use the LibrePass passkey through a local native-messaging helper. It
is the browser test path on macOS/Windows where a browser-visible virtual
FIDO HID device needs signing (Apple entitlement / Windows VHF driver).

```sh
cargo build --release -p librepass-bridge
./extensions/chrome/install-native-host.sh        # macOS/Linux; .ps1 on Windows
# Chrome -> chrome://extensions -> Developer mode -> Load unpacked -> extensions/chrome
# Route 2 (direct BLE): press BOOT on the LibreKey board, then just use the page
#   (bridge auto: TCP if reachable, otherwise BLE). Force BLE: librepass-bridge --ble --check
just desktop-tcp 3210                             # or: librepass pin onboard && just daemon
# open the extension popup -> "重新检查" should show 桥接就绪
```

The page shim overrides `navigator.credentials.create/get` for WebAuthn
calls only, stamps the real page origin from an isolated content script,
and forwards options through the service worker and native host. By default
`librepass-bridge` tries the TCP bridge at `127.0.0.1:3210` and falls back to
a BLE LibreKey board (`--ble` / `--transport ble` forces BLE,
`--ble-name FILTER` picks a board, `--ble-scan-secs N` tunes the scan window);
the BLE link is paired Just Works (no passkey) and kept open across requests.
`librepass-bridge` validates origin/RP ID, builds CTAP2
requests, handles the touch/PIN prompt in LibrePass and returns
browser-shaped `PublicKeyCredential` JSON (`attestation: "none"` is
returned as anonymous `fmt: "none"`; `direct` returns packed
self-attestation). Limitations (conditional mediation / passkey autofill,
cross-origin iframes, ES256 only) are documented in
[extensions/chrome/README.md](extensions/chrome/README.md).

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
    --cose-key "$(jq -r .publicKeyCose reg.json)" --assertion login.json \
    --origin https://example.com

# 2b. User verification (uv=true) with an onboard PIN
librepass pin onboard                       # switch the vault to onboard PIN mode
librepass register --rp-id example.com --user-id alice --uv --pin 1234 > reg.json
librepass login --rp-id example.com --uv --pin 1234 > login.json
librepass verify-registration --registration reg.json --rp-id example.com --require-uv
librepass verify-assertion --rp-id example.com --cose-key "$(jq -r .publicKeyCose reg.json)" \
    --assertion login.json --require-uv
# without --pin / LIBREPASS_PIN the PIN prompts on the terminal (hidden input);
# `librepass pin change` asks for current, new and repeated PIN

# 3. Inspect the vault
librepass list
librepass info
librepass vault status
librepass doctor

# 3b. Personal items vault (passwords / notes / cards / TOTP, .zkv format)
librepass items init
librepass items add --title GitHub --template password --set username=alice \
    --gen-password=20 --otpauth 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP'
librepass items ls
librepass items get 1 -f username
librepass items otp 1
librepass items export -o items-backup.json

# 4. Persistent daemon over TCP (works on Linux, macOS and Windows)
librepass run --transport tcp --listen 127.0.0.1:3210 --presence ask

# 4b. Linux: virtual FIDO HID device (Chrome / libfido2 see a security key)
#     first install packaging/linux/70-librepass.rules (see docs/platforms.md)
librepass run --transport hid --presence ask

# 5. Desktop passkey simulator: virtual keypad + OLED (GPUI)
cargo run -p librepass-sim
cargo run -p librepass-sim -- --vault ./sim-vault.dat --tcp 127.0.0.1:3210
cargo run -p librepass-sim -- --hid          # Linux: expose as virtual FIDO HID
```

Or through the `justfile` (`just` prints the full recipe list):

```sh
just sim                 # run the simulator (debug)
just sim-tcp 3210        # simulator + CTAPHID-over-TCP bridge on 127.0.0.1:3210
just sim-hid             # simulator + virtual FIDO HID device (Linux /dev/uhid)
just sim-fresh           # simulator on a throw-away vault instead of vault.dat
just udev-install        # Linux: install the udev rule for /dev/uhid + /dev/hidraw*
just daemon-hid          # Linux: CLI daemon over the virtual FIDO HID device
just simr                # simulator, release build
just cli demo            # CLI shortcuts: just cli <args>, just demo, just daemon
just test                # cargo test --workspace (also: just test-sim, just test-core, just test-vault, just test-desktop)
just e2e                 # browser end-to-end: real Chrome ↔ /dev/uhid ↔ anycms-user (see e2e/README.md)
just check               # cargo check --workspace --all-targets
just check-cross         # cross-target type checks (Linux / Windows for core+cli, Windows for sim)
just fmt                 # rustfmt only the changed .rs files (never `cargo fmt --all`)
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
| `register …` | Simulate `navigator.credentials.create()` (makeCredential); `--uv`, auto `excludeList`, `--no-exclude` |
| `login …` | Simulate `navigator.credentials.get()` (getAssertion); `--uv`, `--credential-id ID`, `--all` (getNextAssertion loop) |
| `verify-assertion …` | Verify an assertion against RP policy (`--challenge`, `--origin`, `--require-uv`, `--last-sign-count`) and the COSE key |
| `verify-registration …` | Verify a registration (attestation + clientDataJSON) against RP policy |
| `pin status` / `pin onboard` / `pin client` / `pin change` | Inspect onboard PIN state / switch UV mode / change the onboard PIN |
| `demo` | Register → login → verify on a temporary vault |
| `run [--transport hid\|tcp] [--listen addr] [--presence ask\|auto\|deny]` | Run the authenticator daemon |
| `doctor` | Check data dir, vault and virtual HID availability |
| `items init` / `ls` / `get` / `otp` / `add` / `rm` / `export` / `import` / `gen` | Personal items vault (`.zkv`): create; list/search (`-q`, `-t`, `--favorite`, `--json`); show item (`-f field`); current TOTP code; add with `--set k=v`, `--gen-password[=LEN]`, `--otpauth`; delete; JSON backup export/import; random password generator (`--no-symbols`, `--no-ambiguous`). `--file PATH` overrides the vault path |

Global options: `--data-dir DIR` (env `LIBREPASS_DATA_DIR`), `--passphrase PW`
(env `LIBREPASS_PASSPHRASE`) and `--pin PIN` (env `LIBREPASS_PIN`, answers
onboard PIN prompts non-interactively). When the vault is encrypted and no
passphrase is supplied, the CLI prompts on a terminal.

`--uv` requires onboard PIN mode (`librepass pin onboard`): the first `--uv`
registration provisions the PIN (`SetFirst` → `ConfirmNew`, like the
simulator), later UV ceremonies verify it; failures consume the retry counter.
RP-side verification with `verify-assertion` / `verify-registration` checks
`clientDataJSON` type, challenge and origin, `rpIdHash`, UP/UV flags, the
ES256 signature and (with `--last-sign-count`) signature-counter
monotonicity.

Default vault locations:

| OS | Path |
|----|------|
| Linux | `$XDG_DATA_HOME/librepass/vault.dat` or `~/.local/share/librepass/vault.dat` |
| macOS | `~/Library/Application Support/librepass/vault.dat` |
| Windows | `%APPDATA%\librepass\vault.dat` |

The personal items vault is `items.zkv` in the same directory (override with
`--items-vault PATH` on the desktop app or `items --file PATH` on the CLI).
The crate `librepass-vault` bundles SQLite, so cross-compiling the CLI
(default feature `items`) or the desktop app requires a target C compiler.

## GUI simulator (`librepass-sim`)

`librepass-sim` is a GPUI desktop app (built on `gpui-kit`) that turns the
software authenticator into something that feels like the physical token.
Its board logic is ported from LibreKey's own on-device UI
(`librekey-ui` + firmware `board.rs`), so the screen text, key handling
(15 ms debounce, 700 ms long press), PIN rules and menu behave the same as on
the hardware.

The window has two halves:

- **Device card** — the 128×64 OLED (rendered pixel-for-pixel from the same
  5×7 framebuffer the firmware uses, scaled 3×), a status LED (solid / slow /
  fast blink), and a 4×3 keypad. Keys can be clicked with the mouse or typed
  on the computer keyboard; holding a key fills a progress bar and becomes a
  long press at 700 ms.
- **Simulator console** (the relying-party / browser side of WebAuthn):
  - **Status chips** — vault, credential count, PIN (set + retries), UV mode,
    `virtual HID`, `TCP bridge` (bound address or `off`) and current on-screen
    state.
  - **WebAuthn ceremony form** — RP ID, user name, *Require user verification*
    toggle, **Register passkey**, **Sign in**, **Change PIN**. While a ceremony
    is running or the device is waiting for keypad input, the buttons and UV
    toggle are disabled, the card shows a `WAITING FOR KEYPAD` / `BUSY` badge
    with a banner, and the hint tells you which keypad keys answer the prompt.
    **Change PIN** is disabled in clientPIN mode.
  - **WebAuthn result** — what the RP received and verified:
    - *registration*: `credentialId`, COSE `publicKeyCose`, `authData` flags
      (UP / UV / AT, signCount, attestation `fmt`), `rpIdHash`,
      `clientDataJSON` summary (type + origin) and the fresh `challenge`;
    - *assertion*: `credentialId`, user, `authData` flags, `clientDataJSON`
      summary + `challenge`, and the **RP verification**
      (`verify_assertion_expected`: the ceremony challenge and origin the RP
      sent, `rpIdHash`, UP/UV policy, signature-counter monotonicity against
      the RP-tracked counter, and the ES256 signature) shown as
      `VERIFIED · UV ✓` / `VERIFIED · no UV` / `INVALID ✗`; failures show up as
      `FAILED ✗` with the CTAP error text.
    - each ceremony generates a fresh 32-byte challenge and the RP tracks the
      last signCount per credential, so replay/regression would be reported as
      `INVALID ✗`.
  - **Passkeys in vault** — the stored credentials (RP ID resolved when used in
    this session, user name, credential ID prefix, resident flag, credProtect
    level, sign count) with a per-row **remove** action that deletes the
    passkey from the vault and persists it.
  - **Activity log** — timestamped record of every operation and error code
    (newest first, up to 40 entries).
  - The whole console column is a vertical scroll area with an
    always-visible scrollbar (mouse wheel or drag the thumb), so every card,
    passkey row and log entry stays reachable when the window is short or the
    content grows.

Keypad controls (same on hardware and simulator):

| Screen | Keys |
|--------|------|
| Idle | hold `#` → open menu |
| Menu (`Change PIN`, `About`, `Back`) | `2` / `8` move, `#` select, `*` or `5` close |
| Touch prompt (`Register?` / `Sign in?`) | `#` confirm, `*` deny |
| PIN prompt | digits append, `*` backspace, hold `*` clear, `#` submit, hold `#` cancel |

Keyboard mapping while the console text fields are not focused: `1`–`9`,
`0`, `*` (or Backspace) and `#` (or Enter, Shift+3). `Esc` leaves a text field.

Typical flows:

1. **First registration with UV** — leave *Require user verification* on,
   click **Register passkey**. The OLED asks for a new PIN (`SetFirst`), then
   `Repeat PIN`, then the touch prompt `Register?`. Confirm with `#`.
2. **Sign in** — click **Sign in**, enter the PIN on the keypad, confirm the
   touch prompt. A wrong PIN decrements the retry counter shown on screen.
3. **Change PIN** — hold `#` on the keypad to open the menu, pick
   `Change PIN`, answer `Old PIN` / `New PIN` / `Repeat PIN`.
4. **TCP bridge** — start with `--tcp 127.0.0.1:3210` and the same device is
   reachable over CTAPHID/TCP (the log prints the bound address). Touch and PIN
   prompts appear on the simulated board.
5. **Virtual FIDO HID** — on Linux the simulator exposes the virtual FIDO HID
   device automatically (`--hid` forces it and fails if unavailable; after
   `just udev-install`) and Chrome / libfido2 see *LibrePass Virtual Passkey*
   as a security key; touch and PIN prompts appear on the simulated
   keypad/OLED. Can be combined with `--tcp`.
6. **Tray** — closing the window hides the simulator to the system tray while
   the device (and `--hid` / `--tcp`) keeps running; pick *Show LibrePass* to
   reopen the window or *Quit LibrePass* to exit. The tooltip shows the
   passkey count, HID backend and the live device state (e.g. `busy: …`).

Options:

| Flag | Meaning |
|------|---------|
| `--vault PATH` | Vault file (default: the LibrePass data dir's `vault.dat`) |
| `--passphrase PW` | Vault passphrase (env `LIBREPASS_PASSPHRASE`) |
| `--client-pin` | Keep clientPIN mode instead of switching the vault to onboard PIN (`uv`) |
| `--tcp HOST:PORT` | Also serve the same device over the CTAPHID-over-TCP bridge |
| `--hid` | Expose the same device as the platform virtual FIDO HID device (Linux `/dev/uhid`; needs `packaging/linux/70-librepass.rules`); on Linux this is tried by default and a failure is only logged |
| `--no-hid` | Do not expose the virtual FIDO HID device |

By default the simulator switches a non-PIN vault to onboard PIN (`LKS3`
`uv_mode = internal`) so `uv: true` requests exercise the on-device PIN
flow; the mode is persisted in the vault.

## Library use

```rust
use librepass_core::{Device, PresenceMode};
use librepass_core::webauthn::{
    register, login, login_all, verify_assertion, verify_assertion_expected,
    verify_registration, AssertionExpectation, RegistrationExpectation,
    RegistrationOptions, AssertionOptions,
};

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
makeCredential with a confirmation prompt). `librepass-sim` adds unit tests for
the ported board logic (keypad, PIN entry, menu, display, `SimPlatform`) and
integration tests that drive the full simulator through the keypad: onboard
PIN provisioning + registration, sign-in with PIN, change PIN from the menu,
wrong PIN and denial, and a raw CTAPHID `INIT` + `getInfo` round-trip through
the TCP bridge.

### Browser end-to-end (`just e2e`)

Not part of `cargo test --workspace`: it needs Linux, a writable `/dev/uhid`,
Chrome/Chromium, Xvfb, xdotool, pnpm and a checkout of
[anycms-user](https://git.404.net.cn/anycms-rs/anycms-user) next to the
LibreKey workspace (see [e2e/README.md](e2e/README.md)).

```sh
just e2e                # build the React test site + anycms-user's `webauthn_e2e` example, then run
just e2e-serve          # by hand instead: run the relying party for your own browser…
just e2e-uhid           # …and the simulator, injecting the virtual device (fresh vault each time)
```

A **real Chrome** talks to a real relying party — `anycms-user`'s own
`webauthn_e2e` example, serving a small React test site (`e2e/web`) — while
the authenticator is the simulator exposed as a virtual FIDO HID device.
Nothing between the browser and the device is faked: the CTAPHID frames cross
the kernel's uhid/hidraw path. The test plays both ends, answering PIN and
touch prompts on the virtual keypad and clicking the React app, and asserts
what the relying party concluded:

- passkey enrolment → passkey sign-in (PIN + touch on the device),
- security key as the second factor of a password sign-in,
- sign-in without a username (discoverable passkey; "Continue" is clicked in
  Chrome's account picker),
- declining on the device (nothing is bound; a later attempt succeeds),
- binding the same device twice (`excludeList`, `InvalidStateError`).

Cross-target checks: `librepass-core` and `librepass-cli` type-check for
`x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc` and
`x86_64-pc-windows-gnu` without a cross toolchain. `librepass-sim` depends on
`gpui-kit`/GPUI, whose build scripts need native platform tools: on macOS
`--target x86_64-pc-windows-msvc` works when Homebrew's `llvm-rc` is on
`PATH`; Linux and Windows builds are meant to be produced on the respective
host.

## Documentation

- [docs/architecture.md](docs/architecture.md) — crates, modules, vault format, CTAPHID framing
- [docs/platforms.md](docs/platforms.md) — Linux / macOS / Windows transport support
- [docs/roadmap.md](docs/roadmap.md) — known limitations and next steps
- [docs/progress.md](docs/progress.md) — development progress log (milestones, verification, plan)
- [docs/design/product-gui.md](docs/design/product-gui.md) — `librepass-desktop` product GUI design
- [docs/design/sim-gui.md](docs/design/sim-gui.md) — `librepass-sim` simulator UI design

## License

MIT OR Apache-2.0