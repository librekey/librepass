# Roadmap and known limitations

## Implemented (current milestone)

- Cross-platform workspace (`librepass-core` + `librepass-cli`) reusing
  `librekey-core` for CTAPHID/CTAP2.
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

- **PIN / user verification.** The desktop platform does not answer
  `Prompt::Pin`; onboard PIN setup/entry is not wired into the CLI or a dialog.
  Credentials registered with `credProtect` level 3 (which require UV) can be
  created but cannot be asserted until PIN handling is added.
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
2. **PIN / UV support** — drive `Prompt::Pin` from the CLI (PIN entry dialog),
   complete `clientPIN` flows and onboard PIN (`LKS2` `uv_mode`), so
   `credProtect` level 3 and UV-required operations work end to end.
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