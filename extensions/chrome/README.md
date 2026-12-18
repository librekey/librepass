# LibrePass WebAuthn Bridge (Chrome / Edge extension)

A Manifest V3 browser extension plus a small native-messaging helper
(`librepass-bridge`) that lets ordinary web pages complete the normal
**WebAuthn registration and sign-in flows** with the LibrePass software
passkey, on macOS, Windows and Linux, **without** a virtual HID device or
Apple/Windows signing.

```
web page JS
  navigator.credentials.create/get(options.publicKey)
        │  (page-shim.js, MAIN world)
        ▼
content.js (isolated world, stamps the real page origin)
        │  chrome.runtime.sendMessage
        ▼
background.js (MV3 service worker)
        │  chrome.runtime.connectNative("com.librepas.webauthn_bridge")
        ▼
librepass-bridge
(native messaging host, transport auto | tcp | ble)
        ├── TCP (route 1): CTAPHID-over-TCP 64-byte reports ──▶ LibrePass
        │                                                       (desktop / sim / `librepass run --transport tcp`)
        └── BLE (route 2): FIDO BLE GATT 0xFFFD (scan → connect → Just Works → MSG frames)
                                                                 ──▶ ESP32 LibreKey board
```

The helper validates the WebAuthn options like a browser does (origin ↔
RP ID, challenge, ES256, allow/exclude lists, user verification), runs
`authenticatorMakeCredential` / `authenticatorGetAssertion` over the
selected transport, and returns browser-shaped `PublicKeyCredential`
JSON. The extension turns that back into `PublicKeyCredential` objects
(RP server verification works unchanged).

**Transport selection** (route 2: direct BLE LibreKey, no TCP daemon and no
virtual HID device):

| Mode | How | When to use |
|------|-----|-------------|
| `auto` (default) | TCP bridge at `--upstream` if something is listening, otherwise direct BLE LibreKey | Normal usage: the helper works with either LibrePass desktop/CLI `--tcp` or just a BLE board |
| `tcp` (`--tcp` / `--transport tcp`) | TCP only | Force the LibrePass bridge |
| `ble` (`--ble` / `--transport ble`) | BLE only | Skip TCP probing; talk straight to the board |

For BLE: press **BOOT** on the LibreKey board to open its 60 s discovery
window, then trigger WebAuthn in the page (or run
`librepass-bridge --ble --check`). The helper scans for `LibreKey-*` / FIDO
`0xFFFD`, connects, waits for the OS to pair. **Current LibreKey firmware
uses Just Works (no passkey/PIN to type)** — allow the system pairing
request if macOS/Windows asks; only legacy KeyboardOnly firmware shows a
6-digit code (not handled by the bridge). After the encrypted link passes a
FIDO `PING` check, CTAP2 requests travel as FIDO BLE `MSG` frames. The link
stays open for the lifetime of the helper process (Chrome keeps it while
the extension port is connected), so later `create`/`get` calls are fast;
if the board disconnects, press BOOT again and retry. BLE registrations
report `transports: ["ble"]`.

Environment variables read by the helper (set them in the browser's
environment, or wrap the binary in a small shell script passed to
`install-native-host`): `LIBREPASS_BRIDGE_TRANSPORT=auto|tcp|ble`,
`LIBREPASS_BLE_NAME=<name/id/address substring>` (e.g. `LibreKey-C6`),
`LIBREPASS_BLE_SCAN_SECS=<n>`, `LIBREPASS_TCP_ADDR=HOST:PORT`. CLI flags
`--transport`, `--ble`, `--tcp`, `--ble-name`, `--ble-scan-secs`,
`--upstream` behave the same and are handy for `--check`.

## Files

| File | Purpose |
|------|---------|
| `manifest.json` | MV3 manifest (pinned extension ID `fohgmgfafmljgljflabfglmjihfkedbc` via `key`) |
| `page-shim.js` | MAIN-world `navigator.credentials.create/get` override + credential/response object construction |
| `content.js` | isolated-world relay; overwrites `options.origin` with the real page origin |
| `background.js` | service worker; multiplexes requests over the native-messaging port |
| `popup.html` / `popup.js` / `popup.css` | status popup (probes the TCP bridge through the native host) |
| `install-native-host.sh` | macOS / Linux native-host manifest installer (Chrome, Chromium, Edge, Brave) |
| `install-native-host.ps1` | Windows native-host manifest + registry installer |
| `tests/shim_smoke.mjs` | Node-only DOM stub test for `page-shim.js` (optional) |

## Build & install

1. **Build the bridge helper** (adds `librepass-bridge` to `target/release`):

   ```sh
   cargo build --release -p librepass-bridge
   ```

2. **Install the native-messaging host manifest** (tells Chrome where the
   helper is and allows this extension ID):

   macOS / Linux:

   ```sh
   ./extensions/chrome/install-native-host.sh
   # or pass an explicit binary path:
   ./extensions/chrome/install-native-host.sh /path/to/librepass-bridge
   ```

   Windows (PowerShell):

   ```powershell
   .\extensions\chrome\install-native-host.ps1
   # or: .\install-native-host.ps1 -BridgeExe C:\path\to\librepass-bridge.exe
   ```

3. **Load the extension**: open `chrome://extensions` (or
   `edge://extensions`), enable **Developer mode**, choose **Load unpacked**,
   and select this `extensions/chrome` directory. Requires Chrome/Edge 111+
   (MAIN-world content scripts).

4. **Start LibrePass with the TCP bridge** (default upstream
   `127.0.0.1:3210`):

   - **Route 2 (optional, no daemon needed):** skip this step, press BOOT on
     the BLE LibreKey board, and let the helper fall back to BLE (or force it
     with `LIBREPASS_BRIDGE_TRANSPORT=ble` / `--ble`). The board must be in
     BLE range of the computer; the encrypted, bonded link is verified with a
     FIDO `PING` before the first CTAP2 request.
   - Desktop TCP bridge (recommended for the software passkey; onboard-PIN
     mode is the default, nice approval / PIN modals):

     ```sh
     librepass-desktop --tcp 127.0.0.1:3210
     # or: just desktop-tcp 3210
     ```

   - CLI daemon (run `librepass pin onboard` once first so `uv=true` can
     prompt for the onboard PIN on the terminal):

     ```sh
     librepass pin onboard
     librepass run --transport tcp --listen 127.0.0.1:3210
     # or: just daemon
     ```

   - Simulator: `librepass-sim --tcp 127.0.0.1:3210` (`just sim-tcp 3210`).

5. Open the extension popup and click **重新检查**. It should show
   **桥接就绪** with the upstream address and CTAPHID channel (TCP) or
   **桥接就绪（BLE LibreKey）** with the board name/address/MTU (BLE). If not,
   the popup shows the exact error (native host missing, TCP bridge not
   running, board not in its BOOT discovery window, Bluetooth permission
   denied, ...).

6. Open any WebAuthn test page (e.g. `https://webauthn.io`, or your own RP on
   `https://…` / `http://localhost:…`), click **Register / Sign in**:
   LibrePass shows the touch/PIN prompt; approve it once and the page gets the
   registration/assertion JSON, which the RP server verifies normally.

## Behaviour details

- **Intercepted only**: `navigator.credentials.create/get` with
  `options.publicKey` (WebAuthn). Password / federated credentials are
  passed through to the browser's original methods.
- **Origin binding**: `content.js` stamps `origin = window.location.origin`
  from the isolated world; pages cannot spoof another origin. The bridge
  enforces HTTPS (or HTTP on `localhost` / `127.0.0.1` / `[::1]`) and checks
  that `rpId` is the origin host or a registrable suffix of it.
- **Origin / RP ID**: if the site omits `rp.id` / `rpId`, the page hostname
  is used (the WebAuthn default).
- **User verification**: `userVerification: "required"` and `"preferred"`
  map to CTAP `uv = true` (LibrePass asks for the onboard PIN; the first
  UV ceremony provisions it); `"discouraged"` maps to `uv = false` (touch
  only).
- **Resident keys**: `residentKey: "required" | "preferred"` (or omitted)
  creates a discoverable passkey; `"discouraged"` creates a non-resident
  credential. Passkey-style discoverable sign-in (no `allowCredentials`)
  works and returns `response.userHandle`.
- **Attestation**: `attestation: "direct" | "enterprise"` returns LibrePass'
  packed self-attestation; `"none"` (the default) and `"indirect"` return an
  anonymous `fmt: "none"` attestation object with empty `attStmt` (some RP
  libraries reject `packed` when `none` was requested).
- **Errors**: CTAP `CREDENTIAL_EXCLUDED` becomes `InvalidStateError`; missing
  credentials, timeouts, touch/PIN cancellation and bridge failures become
  `NotAllowedError`; unsupported algorithms become `NotSupportedError`;
  policy violations become `SecurityError`; malformed options become
  `TypeError`.
- **Capability hints**: `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()`
  resolves `true` and `isConditionalMediationAvailable()` resolves `false`
  (see limitations).

## Limitations

- This is a **WebAuthn API shim**, not a real FIDO HID / platform
  authenticator. The browser's own WebAuthn UI, passkey autofill
  (`mediation: "conditional"`), cross-origin iframe WebAuthn and
  `navigator.credentials.get` inside workers are not intercepted. The page
  script must call `navigator.credentials.create/get` in the top-level
  window (the content scripts run in the top frame only).
- A page calling `get()` with `mediation: "conditional"` fails with
  `NotSupportedError`; `isConditionalMediationAvailable()` reports `false`,
  so sites with a passkey button fall back to the normal flow.
- `authenticatorAttachment` is always reported as `"cross-platform"`;
  `transports` is `["usb"]` for TCP (software authenticator) and `["ble"]`
  when the registration went through a BLE LibreKey board.
- Only ES256 (`alg: -7`) credentials are supported (LibrePass' CTAP2 core).
- Sites that require browser-native platform-authenticator attestation
  (e.g. Apple/Google passkey syncing attestation) will not accept the
  packed self-attestation; standard self-attestation / `none` RPs do.
- The native host defaults to `auto`: it connects to the TCP bridge at
  `127.0.0.1:3210` when reachable and otherwise talks to a BLE LibreKey
  board. Override with `LIBREPASS_TCP_ADDR=HOST:PORT`,
  `LIBREPASS_BRIDGE_TRANSPORT=tcp|ble|auto`, `LIBREPASS_BLE_NAME=...` in the
  environment that launches the browser (or a wrapper executable passed to
  `install-native-host`).
- BLE boards only advertise during their 60 s BOOT discovery window, so a
  fresh connection (after the helper restarts or the link drops, e.g. after
  Chrome restarts the service worker) needs the BOOT key again. Just Works
  pairing has no MITM protection (it is the firmware's current headless
  default); use the TCP desktop path if you need PIN/UV approval on the host.
- Native messaging host manifests are per user; re-run the installer if you
  move the bridge binary.
- The extension ID is pinned by the `key` field in `manifest.json`; if you
  replace that key you must also update `EXTENSION_ID` in the installer
  scripts and `allowed_origins`.

## Testing

```sh
cargo test -p librepass-bridge    # bridge end-to-end: register → sign in → RP verify, errors, framing
node extensions/chrome/tests/shim_smoke.mjs   # optional: page-shim DOM-stub smoke test
```

The Rust tests spin up an in-process CTAPHID-over-TCP upstream with an
onboard-PIN device and drive the exact JSON requests the extension sends,
including `verify_registration` / `verify_assertion_expected` on the
returned browser-shaped JSON.