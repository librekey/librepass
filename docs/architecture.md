# Architecture

LibrePass is split into the crates below, all living in one Cargo workspace:

| Crate | Type | Responsibility |
|-------|------|----------------|
| `crates/librepass-core` | library | vault, platform seam, device driver, WebAuthn simulation, transports |
| `crates/librepass-vault` | library | encrypted personal items vault (`.zkv` format, ported from zkv): passwords/notes/cards/TOTP, FTS5 search, password generator |
| `crates/librepass-cli` | binary `librepass` | command-line interface (incl. `items …` subcommands) |
| `crates/librepass-runtime` | library | generic authenticator runtime: device thread, commands/events, WebAuthn ceremonies, transports (`DevicePlatform` seam) |
| `crates/librepass-sim` | library + binary `librepass-sim` | GPUI hardware-token simulator: virtual keypad + OLED + `SimPlatform` on top of the runtime |
| `crates/librepass-desktop` | library + binary `librepass-desktop` | GPUI product GUI: passkey vault, items vault (保险箱) page, approval/permission modals (`ProductPlatform`), tray |
| `crates/librepass-bridge` | library + binary `librepass-bridge` | Chrome native-messaging host: validates WebAuthn options, drives CTAPHID-over-TCP (`TcpDevice`) and returns browser-shaped credentials for `extensions/chrome` |
| `crates/librepass-hardware` | library | ESP32 board workflow for the desktop GUI: serial console + BLE pairing log parser, firmware build/flash, FIDO HID detection and CTAP2 authenticator management (`CtapChannel`: USB HID / BLE), host BLE central (`ble_host`: scan / GATT connect / FIDO frame exchange over `0xFFFD`) |
| `extensions/chrome` | MV3 browser extension (JS) | MAIN-world page shim for `navigator.credentials.create/get`, isolated-world origin relay, service worker native-messaging client, popup and native-host installers |

The protocol layer (CTAPHID link, CTAP2 commands, CBOR, crypto, state
serialization) is **not** duplicated here: it comes from `librekey-core` in the
sibling repository `../librekey`. LibrePass supplies the host-side pieces a
hardware token gets from its firmware: persistent storage, user presence and
host transports.

## `librepass-core` modules

- **`vault`** — `FileStorage` implements `librekey_core::storage::Storage`.
  The whole authenticator snapshot is kept in memory between commits and
  written atomically:
  `serialize → vault.dat.tmp (mode 0600, fsync) → rename → fsync(parent dir)`.
  Secrets (`key`, `committed`, `pending`) are zeroized on `Drop`.
- **`platform`** — `DesktopPlatform` implements `librekey_core::platform::Platform`
  (`fill_random`, `set_prompt`, `poll_user`). `PresenceMode` selects the touch
  policy: `Auto` confirms touch prompts immediately, `Deny` always declines,
  `Interactive` waits for a `PresenceSignal` (shared `AtomicBool`/`AtomicU8`)
  that a UI thread — the CLI's stdin prompt or a test — approves or cancels.
  `Prompt::Pin` (onboard PIN) is exposed on the same `PresenceSignal`:
  `pin_request() -> Option<PinRequest { purpose, retries_left, min_len, max_len }>`,
  `submit_pin(&[u8])` and `cancel_pin()`; `DesktopPlatform::poll_user` turns a
  submitted PIN into `UserEvent::Pin(PinInput::Entered | Cancel)`. The CLI
  spawns a responder thread (`librepass-cli/src/pin_prompt.rs`) that answers
  either from `--pin` / `LIBREPASS_PIN` or by prompting on the terminal (hidden
  input on a TTY, one line per prompt otherwise).
- **`device`** — `Device<P: Platform = DesktopPlatform>` wraps
  `librekey_core::router::Router<FileStorage, P>`. The platform is a type
  parameter so the simulator (or any other board/UI) can plug in its own
  `Platform` implementation; `librepass-core` helpers (`webauthn::register/login`,
  `transport::tcp::serve`, `transport::hid::run`) are generic over `P` too.
  `Device::open` is only defined for the default `DesktopPlatform`; other
  platforms are built with `Device::from_storage(storage, platform)`.
  - `transact(cid, cmd, payload)` frames a CTAPHID message on the host side,
    pumps `Router::on_report` / `tick` / `next_packet` and reassembles the reply
    (collecting keepalives).
  - `ctap2(cmd, params)` / `get_info()` send CTAP2 commands over CTAPHID_CBOR.
  - `feed_packet` / `poll` / `drain` expose the packet level for long-running
    transports.
  - `frame_message` (standard CTAPHID host framing, see below).
- **`webauthn`** — builds `clientDataJSON`, calls makeCredential/getAssertion
  through the device and returns browser-shaped results:
  `Registration::to_json_value()`, `Assertion::to_json_value()`,
  `parse_attestation_object`, `parse_cose_es256_key`.
  - `login_all()` follows `numberOfCredentials` with
    `authenticatorGetNextAssertion` (0x08, empty CBOR map `0xa0`) to return
    every assertion a discoverable login matches; `login()` returns the first.
  - RP-policy verification: `verify_assertion_expected(.., &AssertionExpectation)`
    checks `clientDataJSON` (`type == "webauthn.get"`, `crossOrigin`,
    optional `origin` and `challenge`), `rpIdHash`, the UP flag, optional
    UV requirement, signature-counter monotonicity (`last_sign_count`, 0 =
    first use) and the ES256 signature over
    `authData || SHA-256(clientDataJSON)`; `verify_assertion(rp_id, ..)` is
    the rpIdHash + signature subset. `verify_registration(..,
    &RegistrationExpectation)` checks `webauthn.create`, origin, challenge,
    rpIdHash, UP/UV and returns the parsed attestation (`fmt`, credential ID,
    COSE key, AAGUID, flags).
- **`info`** — parses `authenticatorGetInfo` responses into `DeviceInfo`.
- **`cbor`** — a small owned CBOR value tree (`Value`) used to decode CTAP2
  responses; encoding goes through `librekey_core::cbor::Writer`.
- **`config`** — platform data directory and `vault.dat` path resolution.
- **`transport::tcp`** — CTAPHID over TCP, see below.
- **`transport::hid`** — user-space virtual FIDO HID device per platform, see
  [platforms.md](platforms.md).

## Vault file format (`vault.dat`)

```
offset  size  field
0       4     magic "LPRV"
4       1     version = 1
5       1     flags (bit 0 = AES-256-GCM encrypted)
6       2     reserved (0)
8       4     iterations (PBKDF2-HMAC-SHA256, big-endian)
12      16    salt
28      12    nonce
40      ...   body
```

* Encrypted body = AES-256-GCM(plaintext snapshot), with the 40-byte header
  passed as additional authenticated data (AAD). The 16-byte GCM tag sits at
  the end of the body.
* Key = PBKDF2-HMAC-SHA256(passphrase, salt, iterations), single 32-byte block
  built from `librekey_core::crypto::hmac_sha256`. Default work factor
  `DEFAULT_ITERATIONS = 100_000`.
* A fresh random salt (when encrypting) and nonce (every commit) are generated
  with the OS RNG.
* Maximum snapshot size is `librekey_core::state::MAX_STATE_LEN` (3328 bytes
  for the current LKS3 layout, which fits 8 resident credentials —
  `librekey_core::state::MAX_CREDENTIALS`). `vault::CAPACITY` mirrors it, so
  `FileStorage` accepts every snapshot the core can produce.

Open semantics (`FileStorage::open(path, passphrase)`):

| Vault on disk | Passphrase | Result |
|---------------|-----------|--------|
| encrypted | none | `VaultError::PassphraseRequired` |
| encrypted | correct | decrypted snapshot |
| encrypted | wrong / tampered | `VaultError::DecryptFailed` (file untouched) |
| plaintext | none | plaintext snapshot (development mode) |
| plaintext | given | immediately encrypted in place (upgrade) |
| missing | none / given | new empty vault (plaintext / encrypted) |

Decryption happens in `Device::open` *before* `Authenticator::new`, so a wrong
passphrase can never be mistaken for a fresh state that overwrites the vault.

`vault_status(path)` reads only the header (no passphrase needed) and reports
whether the vault exists, is encrypted, its work factor and sizes.

## Items vault (`items.zkv`)

Alongside `vault.dat` (passkey authenticator state) the desktop app and CLI manage
a second, independent encrypted file for personal items — passwords, notes, cards,
Wi-Fi, bank accounts, SSH keys, identities, email settings and TOTP secrets.
It uses zkv's container format unchanged, so existing `.zkv` files open directly
(see [design/vault-integration.md](design/vault-integration.md)):

```
offset  size  field
0       4     magic "ZKV1"
4       1     version = 1
5       1     flags
6       4     Argon2id m_cost (KiB, little-endian)
10      4     Argon2id t_cost (little-endian)
14      4     Argon2id p_cost (little-endian)
18      16    salt
34      24    XChaCha20-Poly1305 nonce
58      ...   ciphertext of the whole SQLite database (with 16-byte Poly1305 tag)
```

* Key = Argon2id(passphrase, salt, m=64 MiB, t=3, p=4) — defaults configurable per
  file via the header; AEAD = XChaCha20-Poly1305.
* Plaintext is a SQLite database (schema `items` + `items_fts` FTS5 virtual table)
  kept only in memory while unlocked; every mutation re-encrypts the whole blob
  with a fresh nonce (nonce reuse would break XChaCha20-Poly1305) and replaces
  the file atomically. Upstream zkv dumps the SQLite image into a mode-0600 temp
  file before encrypting; this behaviour is kept as-is for now.
* Secret and TOTP field values are excluded from the FTS index; stored items
  JSON-shape matches zkv (`{template_id, title, fields:[{name, value, kind,
  protected}], favorite, created_at, updated_at}`).
* Default path: `items.zkv` next to `vault.dat` (`config::items_vault_path`);
  desktop `--items-vault PATH`, CLI `librepass items --file PATH`.
* The crate uses bundled SQLite (C source), so cross *checks* of crates that
  depend on it need a target C compiler; `librepass-cli` exposes it as default
  feature `items` and `just check-linux` checks with `--no-default-features`.

## CTAPHID report convention

`librekey-core`'s router, the CTAPHID spec and every wire transport speak the
same standard 64-byte report layout (byte 4 is the type byte):

* initialisation packet: `0x80 | cmd` (`INIT = 0x86`, `CBOR = 0x90`,
  `PING = 0x81`, `ERROR = 0xBF`), 16-bit big-endian length in bytes 5..7, up to
  57 payload bytes in bytes 7..64;
* continuation packet: bare 7-bit sequence number (`0x00..=0x7f`), up to 59
  payload bytes in bytes 5..64.

`device::frame_message` emits this standard format directly and
`Device::transact` parses it directly, so `transport::tcp`, `transport::hid`
and the in-process API are byte-identical to what browsers / `libfido2` /
USB captures use — no report translation layer is needed. `CTAPHID_INIT`
carries exactly the 8-byte nonce (no broadcast CID appended).

## Virtual FIDO HID transport

`transport::hid` opens the platform backend (`VirtualHid` trait:
`recv_output(timeout)` / `send_input(report)` / `backend_name()`); reports are
standard CTAPHID in both directions and are fed straight into
`Device::feed_packet` / `Device::poll`. On Linux the backend is `/dev/uhid`
(`hid_linux.rs`); its event codec lives in `uhid_wire.rs` and is unit-tested on
every host. Hosts write OUTPUT reports to the hidraw node bare (libfido2) or
with a leading report-number byte (hidapi, Chrome); Linux ≥ 6.3 forwards the
write unchanged, so `uhid_wire::output_report` strips a leading `00` from a
longer payload before the 64-byte report reaches the stack (without this a
Chrome `INIT` was read as channel `0x00ffffff` and every request timed out).

There are two service loops:

* `hid::run(&mut Device, &mut dyn VirtualHid, &shutdown)` — exclusive device,
  used by `librepass run --transport hid` (the terminal presence/PIN
  responders run in side threads);
* `hid::serve(Arc<Mutex<Device<P>>>, shutdown, ready)` — shared device, used
  by `librepass-sim --hid`; it mirrors `tcp::serve` (keeps the mutex while an
  operation waits for user presence so keepalives flow and no other thread can
  steal the response) and reports the backend opening result via `ready`.

## TCP transport

`librepass run --transport tcp` binds a listener (default `127.0.0.1:3210`).
Framing is intentionally trivial: **one 64-byte HID report per frame in each
direction**, identical to what a USB interrupt pipe would carry.

* Each connection runs `handle_connection` on its own thread; all connections
  share one `Arc<Mutex<Device>>` (CTAPHID supports up to four channels on the
  USB link).
* For every received 64-byte report: `feed_packet` → write all reports from
  `poll()`. While the authenticator waits for user presence the
  loop keeps ticking (every 2 ms) so keepalives and the final response are
  forwarded as soon as the user confirms, cancels or the operation times out.

## `librepass-sim` (GPUI simulator)

The simulator turns the software authenticator into a virtual hardware token
using the same board-UI logic as LibreKey's firmware and `librekey-ui` crate.

- **`board::keypad`** — 4×3 keypad scanner: 12-bit raw key mask → debounced
  `KeyEvent::Pressed` / `KeyEvent::LongPressed` (15 ms debounce, 700 ms long
  press). `Key::ALL` uses the physical order `1..9, *, 0, #`.
- **`board::pin_entry`** — PIN entry state machine (`PinEntry`, `PinAction`,
  4–63 digits), ported from `librekey-ui` with the same wipe-on-drop handling.
- **`board::menu`** — on-device menu (`Change PIN`, `About`, `Back`); LibreKey's
  `Unpair BLE` entry is replaced by `About` because LibrePass has no BLE radio.
- **`board::display`** — 128×64 SSD1306 framebuffer (page layout, 5×7 font) and
  screen renderers: idle (`LibrePass / Passkey / Hold # = menu`), touch prompt,
  PIN prompt, menu and transient messages. Screen text for touch/PIN prompts is
  produced by `librekey_core::ui::render` with `UiProfile::Display`, so the
  wording matches the hardware.
- **`board::platform`** — `SharedBoard` (lock-free key mask + published screen
  snapshot), `SimPlatform: Platform` and the `Board` state machine:
  - `fill_random` from the OS RNG, `set_prompt` latches the active prompt,
    `poll_user` returns `UserEvent::{Confirm, Deny, Pin(...)}` based on key
    input — `Prompt::Touch` is answered with `#`/`*`, `Prompt::Pin` by the PIN
    entry state machine (with `PinPurpose::{SetFirst, ConfirmNew, Verify, ChangeOld, ChangeNew, ChangeNewConfirm}`).
  - Idle: hold `#` opens the menu; menu: `2`/`8` move, `#` select, `*`/`5`
    close. Menu actions are drained by the device thread.
  - Transient toasts (`PIN UPDATED`, `PIN FAILED`, `NO PIN SET`, `PIN BLOCKED`,
    `BUSY`, `ABOUT`) are generated from `CtapError`s and menu actions and
    expire after 2 s.
  - `render()` republishes the framebuffer / LED on every state change; the UI
    reads a `BoardSnapshot { generation, screen, state, led }`.
- **`sim`** — `Sim` is the UI-side handle to a background **device thread**:
  - owns `Device<SimPlatform>` (vault opened synchronously in `Sim::spawn`,
    so passphrase errors surface before the window opens);
  - executes commands from the UI (`Register`, `SignIn`, `StartChangePin`,
    `RemoveCredential`) through `librepass_core::webauthn::{register, login}`,
    `Authenticator::start_change_pin` and `State::remove_credential` +
    `commit_state`;
  - plays the **relying party** too: after every ceremony it emits
    `SimEvent::Ceremony(CeremonyResult)` with the RP-side view used by the
    console —
    - `Registered(RegistrationOutcome)`: `credentialId`, COSE `publicKeyCose`,
      `authData` flags (UP/UV/AT), `fmt`, AAGUID, `rpIdHash`, decoded
      `clientDataJSON` plus its `origin` and `challenge`;
    - `SignedIn(AssertionOutcome)`: `credentialId`, user, flags, signature
      length, `clientDataJSON`/`origin`/`challenge`, and the result of
      `verify_assertion_expected` (`VerifiedInfo { user_present,
      user_verified, sign_count, rp_id_hash }` or the failure text). Each
      ceremony generates a fresh 32-byte challenge, the expectation binds
      `rp`/origin/challenge/UV requirement, and the device thread tracks the
      RP-side last signCount per credential (`rp_sign_counts`) so a
      non-increasing counter is reported as a verification failure. The
      credential public key is rebuilt as a COSE_Key from the stored P-256
      scalar (`crypto::public_key_xy`); registrations are checked with
      `verify_registration`;
    - `Failed { kind, message }` for refused/failed ceremonies;
  - keeps `SimStatus { cred_count, resident_count, pin_set, uv_internal,
    pin_retries, credentials }` up to date; `credentials` lists each stored
    passkey (RP ID resolved from a session map `SHA-256(rpId) → rpId`, falling
    back to `rp#<hash8>`, since the vault only stores the RP hash);
  - calls `Device::poll` every 4 ms, runs the idle-time board poll, drains the
    change-PIN result and menu actions, and reports `SimEvent::Log`,
    `SimEvent::Status` and `SimEvent::Ceremony` back to the UI;
  - exposes deterministic test helpers (`key_down/key_up`, `tap`, `hold`,
    `type_keys`, `remove_credential`, `snapshot`, `recv_event_timeout`).
  - **Onboard PIN**: when `SimConfig::onboard_pin` is set (the default) and the
    vault has no PIN, `spawn` switches `uv_mode` to internal, so `uv: true`
    registrations go through `SetFirst` → `ConfirmNew` → touch confirm and
    `uv: true` assertions through `Verify` → touch confirm.
  - **TCP bridge**: with `SimConfig::tcp_addr` the device is wrapped in
    `Arc<Mutex<Device<SimPlatform>>>` and served by
    `librepass_core::transport::tcp::serve` on a dedicated thread; the bound
    address is logged.
  - **Virtual FIDO HID**: with `SimConfig::hid` the same shared device is
    served by `librepass_core::transport::hid::serve` on a dedicated thread
    (Linux `/dev/uhid`). `serve` opens the platform backend, reports readiness
    through a `SyncSender` (`Sim::spawn` surfaces `open()` errors before the
    window opens; with `SimConfig::hid_optional`, used by the Linux GUI
    default, a failure is logged instead) and pumps reports while holding the
    device mutex, including the user-presence wait loop, exactly like the TCP
    bridge. `Sim::hid_backend()` exposes the backend name for the UI chip and
    tray tooltip.
- **`ui`** — GPUI view (`SimView`, built with `gpui-kit` 1.0):
  - **Device card**: LED indicator, OLED canvas (framebuffer painted as
    horizontal runs of lit pixels, scaled 3×) and the 4×3 keypad. Key caps
    respond to mouse down/up and to computer-keyboard presses (`1`–`9`, `0`,
    `*`/Backspace, `#`/Enter/Shift+3); the held-key progress bar becomes a long
    press at 700 ms.
  - **Simulator console**: status chips, WebAuthn ceremony form (RP ID, user
    name, UV toggle, Register / Sign in / Change PIN — disabled while a
    ceremony is busy, with a `WAITING FOR KEYPAD` / `BUSY` badge and dynamic
    keypad hint), a **WebAuthn result**
    card (credential / public key / flags / clientData summary / challenge and
    the RP verification verdict), a **Passkeys in vault** list with a
    per-passkey **copy** (credential ID → clipboard) / **remove** actions
    (every stored passkey is listed, newest first), and an activity log. The console column is a
    `overflow_y_scrollbar()` area (gpui-component `ScrollableElement`,
    `ScrollbarMode::Always`, dark theme), so cards keep their natural height
    and nothing is clipped when the window is short.
  - A 16 ms background timer pumps `SimEvent`s / board snapshots into the view
    (`spawn_ui_pump`) so LED blinking, toasts and log updates animate without
    user input. The same timer drains tray commands (`tray::poll`), so the
    tray keeps working while the window is hidden.
  - **Tray / background residency** (`tray` module, `tray-icon` 0.28 —
    StatusNotifierItem via `ksni` on Linux): `SimView` is created once and
    kept alive by a GPUI global (`AppHandle`) independent of the window.
    Closing the window hides it (`ActivationPolicy::Accessory` on macOS +
    `remove_window`); the view, device thread and transports keep running.
    *Show LibrePass* reopens a window bound to the same `Entity<SimView>`,
    *Quit LibrePass* calls `cx.quit()`. If the tray icon cannot be created,
    closing the window quits instead.
  - The console's status chips include a `virtual HID` chip showing the
    backend (`linux-uhid`) or `not exposed`, a `TCP bridge` chip showing the
    bound address (green) or `off`, and the live device state chip; the tray
    tooltip is refreshed on every state change with
    `refresh_tooltip(creds, hid_backend, state)`.
  - Busy-state tracking: `SimView::busy()` is true while the OLED shows a
    `Touch`/`Pin` prompt or a button-launched ceremony is queued
    (`pending_launch`, cleared when the prompt appears, on the ceremony result
    / PIN-change log, or after a 30 s safety timeout).

## `librekey-core` reuse

Used directly from `../librekey/crates/librekey-core`:

* `router::{Router, CtapHidLink}` and `platform::{Platform, Prompt, UserEvent, TransportId}`;
* `authenticator::{Authenticator, hid_cmd, BROADCAST_CID, HID_PACKET_SIZE, UP_TIMEOUT_MS}`;
* `ctap2::{CMD_*, AAGUID}`; `state::{State, MAX_STATE_LEN, MAX_CREDENTIALS}`;
* `storage::{Storage, PAGE_SIZE}`; `crypto::{sha256, hmac_sha256, verify_der}`;
* `cbor::{Writer, Reader}`.

LibrePass pins no copy of the protocol: an update in `librekey-core` is picked
up by rebuilding the workspace.
## Browser extension bridge (`librepass-bridge` + `extensions/chrome`)

WebAuthn in a browser cannot target a custom TCP transport, so the bridge
sits between the page and the CTAPHID-over-TCP daemon:

```
page-shim.js (MAIN world)  →  content.js (isolated, real origin)  →
background.js (service worker)  →  native messaging  →
librepass-bridge  →  TcpDevice (CTAPHID over TCP)  →  librepass-core daemon
```

- `librepass-core::transport::tcp::TcpDevice` is the host-side CTAPHID-over-TCP
  client (standard 64-byte reports, `INIT` + lazily allocated channel,
  keepalive skipping). `webauthn::{register, login, login_all}` are generic
  over the new `webauthn::Ctap2Channel` trait, implemented by `Device` and
  `TcpDevice`.
- `webauthn::ctap_to_attestation_object` normalizes CTAP2
  `authenticatorMakeCredential` responses (integer keys `1/2/3`) into
  WebAuthn attestation objects with text keys `fmt`/`authData`/`attStmt`;
  `parse_attestation_object` accepts both, and `strip_attestation_to_none`
  rewrites packed self-attestation to `fmt: "none"` for `attestation: "none"`.
- `librepass-bridge` speaks Chrome native messaging (4-byte host-endian
  length + JSON): `{id, op: "create"|"get"|"status", options}` →
  `{id, ok, result | error: {name, message}}`. It checks the origin/RP ID
  suffix and HTTPS/localhost, maps `userVerification`/resident-key hints,
  enforces ES256, and maps CTAP errors to DOMException names
  (`InvalidStateError`, `NotAllowedError`, `NotSupportedError`,
  `SecurityError`, `TypeError`). It connects to `127.0.0.1:3210` by default
  (override `LIBREPASS_TCP_ADDR`).
- `extensions/chrome` pins its extension ID via `manifest.json`'s `key`; the
  install scripts write the per-user native-host manifest for Chrome,
  Chromium, Edge and Brave.

## `librepass-runtime`

`librepass-runtime` owns everything between the core authenticator and a
front-end: the device thread (4 ms tick: commands, `Device::poll`, onboard
PIN-change result, platform host events), the command/event channel
(`register`, `sign_in`, `change_pin`, `remove_credential` → `Log` / `Status` /
`Ceremony` events), WebAuthn ceremony execution with full RP-side
verification and persistence, and the optional host transports (`tcp`,
virtual FIDO HID via `hid::serve`) sharing the same
`Arc<Mutex<Device<P>>>`.

The platform seam is `DevicePlatform: librekey_core::platform::Platform` plus
optional hooks: `idle()` (per-tick platform polling), `take_host_event()`
(board menu selections → `HostEvent::StartChangePin` / `Notice`) and
`change_pin_refused()`. `librepass-sim` implements it for `SimPlatform`
(keypad scanner / OLED); `librepass-desktop` implements it for
`ProductPlatform` (no-op hooks).

## `librepass-desktop` (product GUI)

`ProductPlatform` wraps `DesktopPlatform` in `PresenceMode::Interactive` and
shares its `PresenceSignal` with the UI: the core's touch confirmations
(`is_waiting` / `request_text` → `approve` / `cancel`) and onboard PIN
prompts (`pin_request` → `submit_pin` / `cancel_pin`) become centered modals
in `AppView`. The view keeps a `Runtime<ProductPlatform>`, the latest
`RuntimeStatus`, the selected credential and an activity ring (last 200 log
lines). A 16 ms pump ingests runtime events, detects prompt start/end (fronts
the window and refreshes the tray tooltip: `等待确认` / `等待输入 PIN`), and
drains tray commands. Pages: Overview, Passkeys (search via
`filter_credentials`, detail panel, copy credential ID to clipboard, delete
with confirmation), Activity, Security (PIN scheme/retries, Change PIN for
onboard PIN mode, transport status) and Settings (vault path, version, quit).
Trays: open window / quit; closing the window hides to the tray.

## Browser end-to-end test (`e2e/` + `crates/librepass-sim/tests/e2e_uhid`)

`just e2e` runs the passkey feature the way a user does: a real Chrome, a
real relying party, and the simulator as a USB security key. Nothing between
the browser and the authenticator is faked — the CTAPHID frames cross
`/dev/uhid` and hidraw.

- **The `webauthn_e2e` example of `anycms-user`** — the web side's backend,
  and it lives in that repository
  (`crates/anycms-user/examples/webauthn_e2e.rs`), not here: the code under
  test on the web side is anycms-user's own example (WebAuthn enrolment,
  second-factor sign-in, passkey sign-in, sign-in without a username) on an
  in-memory SQLite database, also serving the compiled React site under
  `/app`. `just e2e-rp` builds it with cargo and keeps a copy under
  `target/e2e/`; the test runs the binary from the anycms-user checkout
  (`LIBREPASS_E2E_ANYCMS_USER`, else the one next to the LibreKey
  workspace) and falls back to that copy while cargo is relinking the
  example.
- **`e2e/web`** — the React test site (Vite). Each action reports an
  `Outcome { op, ok, summary, detail }` on `window.__rp.last`, which is what
  the test waits for and asserts on. The example serves its build, passed
  with `--web`.
- **`crates/librepass-sim/tests/e2e_uhid`** (feature `e2e`) — the test. For
  each case it starts the RP server on a free port, a `Sim` with `hid = true`
  on a fresh vault, and Chrome on its own Xvfb display; the simulator is
  driven through `Sim::tap` exactly like `sim_flow.rs` (no window).
  - Chrome is driven over the DevTools protocol through
    `--remote-debugging-pipe` (JSON on fds 3/4, no WebSocket, no port);
    `Runtime.evaluate` with `userGesture` supplies the user activation
    WebAuthn requires.
  - The test waits until the hidraw node exists *and* is writable before
    starting Chrome: udev grants access a moment after the node appears, and
    Chrome only probes a device when it shows up.
  - `device::answer_one` reads the OLED state and answers the prompt (PIN
    digits + `#`, then `#` to confirm or `*` to decline) without ever
    answering the same prompt twice. No press is assumed to arrive: the
    device thread may get no sample inside a 45 ms press on a loaded
    machine, so every key is pressed until the screen shows that the device
    took it.
  - Chrome's own dialogs are reached neither by DevTools nor as X windows of
    their own. They are answered with `xdotool` — Escape to dismiss, a click
    on "Continue" in the account picker — and only once the device has
    answered and `DIALOG_SETTLE` has passed: until then the dialog shows a
    different sheet, with the keyboard focus on one of its own controls
    ("Use a phone or tablet", "Turn on"), so Return would pick that instead.
    Chrome also drops a click that comes within a double-click interval of a
    sheet change or of its previous click there — and counts the dropped
    click as input — which is why the first attempt waits and the gaps
    between attempts grow.
