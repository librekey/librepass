# Roadmap and known limitations

> Milestone log and verification status: [progress.md](progress.md).
> UI designs (shared palette/tray icon): [design/product-gui.md](design/product-gui.md),
> [design/sim-gui.md](design/sim-gui.md).

## Implemented (current milestone)

- Cross-platform workspace (`librepass-core` + `librepass-cli` +
  `librepass-sim`) reusing `librekey-core` for CTAPHID/CTAP2.
- **GPUI passkey simulator (`librepass-sim`)** built with `gpui-kit`:
  - board UI ported from LibreKey (`keypad`, `pin_entry`, `menu`, `display`,
    `SimPlatform`) — 4×3 keypad with debounce/long press, 128×64 SSD1306
    framebuffer, LED, on-screen menu (`Change PIN`, `About`), toasts;
  - `Sim` device thread driving `Device<SimPlatform>` from the UI: register,
    sign in, change PIN, live status and activity log;
  - relying-party view in the console: registration result (credential ID,
    COSE public key, authData flags, clientData summary, challenge), assertion
    result verified by the RP with `verify_assertion_expected` (ceremony
    challenge + origin, rpIdHash, UP/UV policy, RP-tracked signCount
    monotonicity, ES256 signature) plus `verify_registration` for
    registrations, passkey list from the vault with remove;
  - onboard PIN (`uv`) provisioning and verification through the keypad
    (`SetFirst` → `ConfirmNew` → touch, `Verify` → touch, retries shown on
    screen, change PIN from the menu);
  - optional CTAPHID-over-TCP bridge for the simulated device;
  - tests: 25 board/controller unit tests + 4 keypad-driven integration flows
    (PIN provisioning + registration, sign-in/change-PIN/deny, ceremony
    results with RP verification and passkey removal, and a raw `INIT` +
    `getInfo` round-trip through the bridge).
- Encrypted vault: AES-256-GCM, PBKDF2-HMAC-SHA256 (100 000 iterations),
  AAD-authenticated header, fresh nonce per commit, atomic tmp→fsync→rename,
  `0600` on Unix, wipe on reset, plaintext→encrypted upgrade.
- WebAuthn simulation: `register`, `login`, `verify-assertion`,
  `verify-registration`, `demo`, `list`, `info`, `remove`, `reset`,
  `vault status|encrypt`, `pin status|onboard|client|change`, `doctor`.
- RP-policy verification in `librepass-core::webauthn`:
  `verify_assertion_expected` (clientDataJSON type/origin/challenge, rpIdHash,
  UP, optional UV requirement, signCount clone detection, ES256 signature),
  `verify_registration` (attestation + clientDataJSON), and `login_all`
  (browser-style `authenticatorGetNextAssertion` loop over multiple
  discoverable passkeys).
- CLI authentication: `--uv` on `register`/`login` (onboard PIN,
  `SetFirst`/`ConfirmNew`/`Verify` prompts on the terminal or via `--pin` /
  `LIBREPASS_PIN`), automatic `excludeList` from existing vault credentials,
  `login --all`, `pin onboard|client|change|status`.
- Presence policies (`auto` / `ask` / `deny`) with an interactive terminal
  prompt and a thread-safe approval signal for tests; the same signal carries
  onboard PIN prompts (`PresenceSignal::pin_request` / `submit_pin` /
  `cancel_pin`) answered by `DesktopPlatform` and a CLI responder thread.
- CTAPHID over TCP transport (standard wire format, multiple concurrent
  connections, keepalive forwarding while waiting for user presence).
- Linux virtual FIDO HID device via `/dev/uhid`: pure UHID wire codec with
  host-independent unit tests (`uhid_wire`), `UHID_GET_REPORT` /
  `UHID_SET_REPORT` error replies, short-event zero extension, output report
  type check; udev rule for `/dev/uhid` + `/dev/hidraw*` in
  `packaging/linux/70-librepass.rules` (`just udev-install`); served from the
  CLI daemon (`--transport hid`), the GPUI simulator (`librepass-sim --hid`,
  tried by default on Linux with a warning-only fallback when the udev rule is
  missing) and just recipes `sim-hid` / `daemon-hid` — Chrome and libfido2
  enumerate the authenticator as *LibrePass Virtual Passkey* on Linux.
- Product GUI (`librepass-desktop`, M1): generic authenticator runtime
  extracted into `librepass-runtime` (`DevicePlatform` seam, transports and
  ceremonies shared with the simulator); GPUI product window with sidebar
  (概览 / 通行密钥 / 活动记录 / 安全 / 设置), searchable passkey list,
  detail panel (copy credential ID, delete with confirmation), status chips
  (unlocked, HID transport, TCP bridge), activity log, security page (PIN
  scheme, Change PIN) and settings; browser/WebAuthn requests surface as
  approval and PIN-entry modals via `PresenceSignal` (fronts the window even
  when hidden in the tray); tray residency; Linux auto virtual HID; recipes
  `desktop`, `desktop-fresh`, `desktop-tcp`, `desktop-hid`, `test-desktop`.
  Tests: runtime codec (3), desktop UI helpers (4) + tray helpers (3),
  product-platform flows (2: onboard-PIN register/sign-in/remove and
  touch-deny).
- Personal items vault (`librepass-vault`, zkv 0.3.1 integration,
  [design/vault-integration.md](design/vault-integration.md)): `.zkv` format
  compatible crate (Argon2id + XChaCha20-Poly1305, in-memory SQLite + FTS5,
  8 templates, TOTP, CSPRNG password generator, otpauth parsing, JSON
  export/import, 20 s clipboard auto-clear); desktop 保险箱 page (unlock/create
  with the shared master passphrase, search + template chips, detail with
  masked secrets, live TOTP, copy, favorite, edit/delete, template picker,
  editor with password generator); CLI `librepass items init|ls|get|otp|add|rm|
  export|import|gen`; upstream fixture compatibility + optional `zkv ls`
  round-trip tests.
- Simulator tray icon (`tray-icon` 0.28; StatusNotifierItem via `ksni` on
  Linux, no GTK): closing the window hides the simulator to the tray while the
  device thread and `--hid` / `--tcp` stay alive; the tray menu reopens the
  window (same view/device) or quits; tooltip and the `virtual HID` / `TCP
  bridge` status chips report the transports, and the tooltip adds the live
  device state. Console polish: busy-state disabling of ceremony buttons and
  the UV toggle with `WAITING FOR KEYPAD` / `BUSY` badge, dynamic keypad
  hint, Change PIN disabled in clientPIN mode, all passkeys listed with
  copy-to-clipboard + remove.
- macOS virtual FIDO HID device via `IOHIDUserDevice` (works when signed with
  the Apple-granted `com.apple.developer.hid.virtual.device` entitlement).
- Windows: explicit `Unsupported` for virtual HID plus TCP fallback; all CLI
  simulation commands work.
- Test suite: UHID wire codec (9), vault (8), WebAuthn/presence/capacity/
  credProtect/RP policy/UV onboarding (14), TCP transport (3), CLI auth
  end-to-end (2), simulator board/controller (25) + simulator flows (4) +
  tray helpers (3); cross-target `cargo check` for Linux and Windows.

## Limitations

- **PIN / user verification.** Both `SimPlatform` (OLED/keypad) and
  `DesktopPlatform` (terminal prompt or `--pin`) answer `Prompt::Pin`;
  `librepass pin onboard` switches the vault to onboard PIN mode so
  `register/login --uv` work from the CLI as well as the simulator. The CLI
  does not yet drive the CTAP2 `clientPIN` protocol from the host side
  (getKeyAgreement / setPIN / getPINToken), so a vault left in clientPIN mode
  rejects `--uv` with guidance to run `librepass pin onboard`.
- **CTAP1/U2F** is not supported by `librekey-core` (CTAPHID_MSG returns
  INVALID_CMD); LibrePass is a passkey (CTAP2) authenticator.
- **Windows virtual HID** is not available (needs a signed kernel VHF driver).
- **macOS virtual HID** requires an Apple-issued entitlement on the signed
  binary; unsigned development builds fall back to TCP/CLI simulation.
- **Browser integration over TCP**: browsers do not speak CTAPHID over TCP
  directly; the TCP bridge is intended for host integrations, proxies, VMs and
  tests. Chrome can use LibrePass directly only through the virtual FIDO HID
  device on Linux (`--transport hid` / `librepass-sim --hid`).
- **Linux UHID runtime verification**: done — `just e2e` drives a real
  Chrome through the virtual FIDO HID device against a real relying party
  (Chrome 159 and libfido2 1.17 on Fedora 45, kernel 7.3); see
  [platforms.md](platforms.md) and [e2e/README.md](../e2e/README.md). The
  first run of that test is what exposed five interop defects (report-number
  prefix on `UHID_OUTPUT`, INIT reply on the new CID instead of the broadcast
  channel, non-canonical map keys and pre-PS key numbers in `getInfo`, and
  credProtect level 2 dropped from verified allowList-less requests). What
  is still open:
  - **Declining on the device does not fail the request in Chrome.** Onboard
    PIN mode advertises `clientPin: false`, which Chrome reads as "supports
    clientPIN, PIN not set"; when the device answers
    `CTAP2_ERR_OPERATION_DENIED`, Chrome therefore asks for a new PIN
    ("PIN required") instead of rejecting the promise, and the RP only learns
    of the refusal once the user cancels that dialog. Omitting `clientPin` in
    that mode (the option then means "no clientPIN support") would make the
    request fail outright, but the current advertisement is pinned by tests
    in `librekey-host`, so it is a deliberate decision to make rather than a
    drive-by fix.
  - `excludeList` matches answer `CTAP2_ERR_CREDENTIAL_EXCLUDED` before user
    presence; CTAP 2.1 §6.1.2 asks for a touch first (so that a silent host
    cannot learn which RPs a key is registered with).
  - Chrome's own dialogs (account picker, PIN prompt, "already registered")
    are browser UI outside the DevTools protocol; the test presses
    Return/Escape through `xdotool`, which needs an X display (Xvfb).
- **Items vault build requirement**: `librepass-vault` bundles SQLite (C);
  cross-*compiling* the CLI (with default feature `items`) or the desktop app
  needs a target-platform C compiler. Cross-check recipes use
  `--no-default-features` (CLI) or skip the desktop. The desktop 保险箱 page
  has no dedicated GUI automation test (logic tests only; interactive UI is
  verified manually, same as the rest of the product GUI).
- **Items vault save temp file**: like upstream zkv, saving writes the SQLite
  image to a 0600 temp file (`VACUUM INTO`) before encrypting and deleting it;
  switching to SQLite's in-memory serialization API would remove that plaintext
  window (tracked in Next steps).
- **Tray runtime verification**: the tray icon and hide-to-tray lifecycle are
  covered by cross-compilation (`x86_64-pc-windows-msvc`, plus `tray-icon`
  ksni for `x86_64-unknown-linux-gnu`) and unit tests for menu mapping,
  tooltip and icon drawing; interactive behaviour (menu clicks, reopen,
  Linux StatusNotifier host) needs manual verification on each desktop.

## Next steps

1. **Native user-presence UI** — replace/augment the terminal prompt with a
   native dialog (or tray notification) per OS when `run` is used as a daemon;
   optionally expose the prompt through the TCP protocol or a control socket.
2. **Host-side `clientPIN` protocol** — implement the browser side of the
   CTAP2 PIN/UV auth protocol in `librepass-core` (authenticatorKeyAgreement,
   setPIN, changePIN, getPINToken, pinUvAuthParam) so `--uv` also works
   against the default clientPIN vault mode and over the TCP bridge, without
   switching the vault to onboard PIN mode.
3. **Windows VHF bridge** — sign a KMDF Virtual HID Framework driver that
   forwards FIDO HID reports to/from the LibrePass process over a named pipe.
4. **macOS distribution** — obtain `com.apple.developer.hid.virtual.device`,
   ship a signed/notarized build and document entitlements provisioning.
5. **Host integration helpers** — a small local proxy/shim (e.g. `ctap2`
   over TCP for QEMU/VM passthrough) so web apps can exercise the simulator
   from a browser. (The browser direction on Linux is covered: Chrome talks to
   the simulator through the virtual FIDO HID device, verified by `just e2e`.)
6. **Vault UX** — passphrase change / re-key, key rotation of PBKDF2
   iterations on open, multiple profiles, `vault export`/`import`; unify the
   desktop unlock flow for `vault.dat` + `items.zkv` in M3 (one passphrase
   prompt, shared auto-lock timer), items vault: remove the plaintext temp file
   on save, optional QR/otpauth image import, passphrase change from the UI.
7. **Hardening** — property tests / fuzzing for the vault header parser and
   CBOR decoding, constant-time comparisons audit, zeroization review.