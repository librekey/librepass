# Roadmap and known limitations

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
    result verified by the RP with `verify_assertion` (ES256 signature,
    rpIdHash, UP/UV, signCount), passkey list from the vault with remove;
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
- WebAuthn simulation: `register`, `login`, `verify-assertion`, `demo`,
  `list`, `info`, `remove`, `reset`, `vault status|encrypt`, `doctor`.
- Presence policies (`auto` / `ask` / `deny`) with an interactive terminal
  prompt and a thread-safe approval signal for tests.
- CTAPHID over TCP transport (standard wire format, multiple concurrent
  connections, keepalive forwarding while waiting for user presence).
- Linux virtual FIDO HID device via `/dev/uhid`.
- macOS virtual FIDO HID device via `IOHIDUserDevice` (works when signed with
  the Apple-granted `com.apple.developer.hid.virtual.device` entitlement).
- Windows: explicit `Unsupported` for virtual HID plus TCP fallback; all CLI
  simulation commands work.
- Test suite: vault (8), WebAuthn/presence/capacity/credProtect (10),
  TCP transport (3); cross-target `cargo check` for Linux and Windows.

## Limitations

- **PIN / user verification.** `librepass-sim`'s `SimPlatform` answers
  `Prompt::Pin` (onboard PIN: setup, verification, change, retry counter) for
  requests driven through the simulator. The CLI's `DesktopPlatform` still does
  not implement `Prompt::Pin`, so `register/login --uv` and credentials
  registered with `credProtect` level 3 are not yet usable from the CLI alone;
  use the simulator or a WebAuthn request against the simulator's TCP bridge.
  `clientPIN` (CTAP2 PIN/UV auth protocol) is not implemented by `librekey-core`.
- **CTAP1/U2F** is not supported by `librekey-core` (CTAPHID_MSG returns
  INVALID_CMD); LibrePass is a passkey (CTAP2) authenticator.
- **Windows virtual HID** is not available (needs a signed kernel VHF driver).
- **macOS virtual HID** requires an Apple-issued entitlement on the signed
  binary; unsigned development builds fall back to TCP/CLI simulation.
- **Browser integration over TCP**: browsers do not speak CTAPHID over TCP
  directly; the TCP bridge is intended for host integrations, proxies, VMs and
  tests.

## Next steps

1. **Native user-presence UI** — replace/augment the terminal prompt with a
   native dialog (or tray notification) per OS when `run` is used as a daemon;
   optionally expose the prompt through the TCP protocol or a control socket.
2. **PIN / UV support** — replay the simulator's `SimPlatform` PIN handling
   in the CLI/desktop platform (PIN entry dialog, `--uv`), and add `clientPIN`
   flows if `librekey-core` gains them, so `credProtect` level 3 and
   UV-required operations work from the CLI too.
   *(Onboard PIN setup/entry/change is done in `librepass-sim`.)*
3. **Windows VHF bridge** — sign a KMDF Virtual HID Framework driver that
   forwards FIDO HID reports to/from the LibrePass process over a named pipe.
4. **macOS distribution** — obtain `com.apple.developer.hid.virtual.device`,
   ship a signed/notarized build and document entitlements provisioning.
5. **Host integration helpers** — a small local proxy/shim (e.g. `ctap2`
   over TCP for QEMU/VM passthrough, or a Chrome DevTools virtual-authenticator
   bridge) so web apps can exercise the simulator from a browser.
6. **Vault UX** — passphrase change / re-key, key rotation of PBKDF2
   iterations on open, multiple profiles, `vault export`/`import`.
7. **Hardening** — property tests / fuzzing for the vault header parser and
   CBOR decoding, constant-time comparisons audit, zeroization review.