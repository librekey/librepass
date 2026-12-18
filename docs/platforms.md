# Platform support

LibrePass builds for Linux, macOS and Windows. The **protocol stack, encrypted
vault, WebAuthn simulation and TCP transport behave identically on all three**.
Only the virtual FIDO HID transport depends on OS support:

| OS | Virtual HID backend | Status | Recommended path |
|----|---------------------|--------|------------------|
| Linux | `/dev/uhid` (kernel UHID) | **Works** with the udev rule in `packaging/linux/70-librepass.rules` (or root) | `librepass run --transport hid`, `librepass-sim --hid`, Chrome / libfido2 |
| macOS | `IOHIDUserDevice` (IOKit) | Requires Apple-issued entitlement `com.apple.developer.hid.virtual.device`; fails with an explanatory error on unsigned builds | Chromium extension + `librepass-bridge` (see below), `--transport tcp` or CLI simulation; HID with entitlement |
| Windows | none in user mode (VHF is kernel-mode, drivers must be signed) | **Unsupported** (explicit error) | Chromium extension + `librepass-bridge` (see below), `--transport tcp` or CLI simulation |

`librepass doctor` probes the environment (including an actual attempt to
create the virtual HID device) and reports exactly what works on the current
machine.

## BLE central (ESP32 hardware boards)

The desktop 硬件设备页 scans and connects ESP32 LibreKey boards (FIDO GATT
service `0xFFFD`) from the host adapter through `btleplug` (`librepass-hardware::ble_host`):

| OS | Backend | Pairing behaviour |
|----|---------|-------------------|
| macOS | CoreBluetooth | Accessing the authenticated `fidoControlPoint` / `fidoStatus` characteristics makes macOS pair on first access. Current firmware advertises `NoInputNoOutput` (Just Works): **no pairing code is needed**, the link encrypts/bonds automatically once the system pairing request is allowed. Older KeyboardOnly firmware still shows the 6-digit dialog; type that code into the board's serial console (the 配对码 field, only shown while the firmware emits a passkey prompt). The bundled `.app` must declare `NSBluetoothAlwaysUsageDescription` when packaging is added (M5); unbundled runs trigger the system Bluetooth permission prompt. |
| Linux | BlueZ (D-Bus) | BlueZ needs a pairing agent; if subscribing/writing fails with an authentication error, pair the board once in the system Bluetooth settings (`bluetoothctl` / GNOME Settings, agent registered) and reconnect — the bonded link then encrypts automatically. Just Works needs no passkey there either. |
| Windows | WinRT | Reading/writing authenticated characteristics on an unbonded peripheral can fail; pair `LibreKey-*` once in Windows Bluetooth settings and reconnect. Just Works needs no passkey. |

Scanning uses `ScanFilter::default()` and filters locally on the `LibreKey-`
name prefix or the `0xFFFD` service. Connects use CTAP2 over FIDO BLE `MSG`
frames (not CTAPHID reports); `librekey-ble` supplies the shared frame
splitter/assembler. Pairing is never driven by a host-side PIN: the host
just waits for the encrypted link and verifies it with a FIDO `PING`; the
serial-console passkey path only activates if the firmware explicitly asks
for Passkey Entry.

The same BLE host is reused by `librepass-bridge` (route 2): the Chrome/Edge
extension's native-messaging host can talk CTAP2 directly to a BLE LibreKey
board, with no TCP daemon or virtual HID needed. `librepass-bridge` defaults
to `auto` (TCP when reachable, otherwise BLE) and keeps the BLE link open for
the lifetime of the native-messaging process; see `extensions/chrome/README.md`.

## Linux — `/dev/uhid`

`transport::hid::hid_linux` opens `/dev/uhid` and emits a `UHID_CREATE2` event
describing a FIDO HID device:

- name `LibrePass Virtual Passkey`, phys `librepass/uhid0`, uniq
  `LibrePass-Virtual-Passkey`, bus `BUS_USB`, VID `0x1209` (pid.codes),
  PID `0x0003`, version `1`;
- report descriptor: usage page `0xF1D0` (FIDO Alliance), usage `0x01`,
  64-byte input + 64-byte output reports, no report IDs — the same descriptor
  as the LibreKey hardware and standard FIDO keys.

The binary event layout is isolated in `transport::hid::uhid_wire`, a pure
codec with unit tests that runs on every host (so macOS CI covers it without
a Linux kernel). All structures are `__packed__`, native endian and match
`include/uapi/linux/uhid.h`:

| Kernel event | Handling in LibrePass |
|--------------|-----------------------|
| `UHID_CREATE2` (11) | Written on open: name/phys/uniq + descriptor + IDs |
| `UHID_OUTPUT` (6) | Only `rtype == UHID_OUTPUT_REPORT` is accepted. Hosts write the hidraw node either bare (64 bytes, libfido2) or with a leading report-number byte (`00 …`, 65 bytes, hidapi/Chrome); Linux ≥ 6.3 passes the write through unchanged, so `uhid_wire::output_report` drops a leading `00` of a longer payload before the 64-byte report is handed to the CTAPHID stack |
| `UHID_INPUT2` (12) | Replies to the host (`size` + 64-byte report) |
| `UHID_GET_REPORT` (9) | Answered with `UHID_GET_REPORT_REPLY` (`err = EIO`, empty data) so `HIDIOCGFEATURE` never blocks in the kernel |
| `UHID_SET_REPORT` (13) | Answered with `UHID_SET_REPORT_REPLY` (`err = EIO`) |
| `UHID_START/STOP/OPEN/CLOSE` | Lifecycle notifications, skipped |
| `UHID_DESTROY` (1) | Written on drop |

Short reads from the kernel are zero-extended per the UHID ABI before
decoding, and short writes are used for outgoing events (the kernel zero-fills
the rest of the struct).

### Permissions

Two device nodes matter:

1. `/dev/uhid` — the control node used to create/destroy the virtual device.
   It is normally root-only.
2. `/dev/hidraw*` — created by the kernel for each HID interface of the
   virtual device (uevent `HID_NAME=LibrePass Virtual Passkey`). Chrome,
   `libfido2` and other hosts must be able to open it.

`packaging/linux/70-librepass.rules` grants the active desktop session
(`uaccess`, plus `plugdev` for headless machines) access to both:

```sh
just udev-install
# or manually:
sudo cp packaging/linux/70-librepass.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=misc --subsystem-match=hidraw
```

On a desktop with systemd-logind, `TAG+="uaccess"` applies to the user with
the active seat session — log out and back in (or re-plug the device) after
installing the rule. Without logind, add your user to the `plugdev` group.
If Chrome still cannot open the node, check `ls -l /dev/hidraw*` and
`udevadm info -q all -n /dev/hidrawX`; as a broad fallback
`SUBSYSTEM=="hidraw", TAG+="uaccess", MODE="0660", GROUP="plugdev"` covers
all hidraw nodes.

On recent systemd distributions the stock rules already do this: the virtual
device is recognised by `60-fido-id.rules` (`fido_id` reads the usage page
`0xF1D0` from the report descriptor), which sets `ID_SECURITY_TOKEN=1`, and
`70-uaccess.rules` turns that into `uaccess` — observed on Fedora 45 (kernel
7.3), where `/dev/uhid` is `0666` and the hidraw ACL for the active user
appears about half a second after the node. `70-librepass.rules` remains the
explicit guarantee for other setups. Either way the access right arrives a
moment *after* the node: a host that only probes a device when it shows up
(Chrome) must not be started against a device created in that same moment,
which the end-to-end test accounts for by waiting for a successful open.

If `/dev/uhid` cannot be opened, `librepass run --transport hid` (and
`librepass doctor`) prints the OS error together with this hint.

### Using it with Chrome / libfido2

1. Install the udev rule (above) and start one of:
   - `just daemon-hid` → `librepass run --transport hid --presence ask`
     (terminal daemon: Enter approves the touch prompt, the onboard PIN is
     asked without echo); or
   - `just sim-hid` → `librepass-sim --hid` (GPUI simulator: the virtual
     device is exposed while the process runs, the on-screen keypad answers
     touch and PIN prompts on the OLED). On Linux the simulator tries this
     automatically even without `--hid` (a missing udev rule is logged as a
     warning and the GUI keeps running; `--no-hid` turns it off). Closing the
     window hides it to the tray icon, so the device stays exposed in the
     background until **Quit LibrePass** is chosen.
   `--hid` and `--tcp` may be combined; both transports then share the same
   authenticator.
2. Verify enumeration: `librepass doctor` reports `virtual HID: working —
   linux-uhid`, and if `libfido2-tools` is installed, `fido2-token -L` lists
   `LibrePass Virtual Passkey` (a `/dev/hidrawX` node appears as soon as the
   device is created).
3. In Chrome open a WebAuthn test site (for example
   <https://webauthn.io>) and pick **Use a security key / external
   authenticator**, then approve the touch prompt on the terminal/OLED and,
   if the vault uses onboard PIN mode with UV, enter the PIN on the keypad or
   terminal.
4. If Chrome shows no device, open `chrome://device-log/` and filter for
   `hid` / `fido`: permission errors mean the hidraw rule did not take effect;
   snap/Flatpak builds of Chrome may need device access granted by their
   sandbox (`flatpak override --device=all <app-id>` or equivalent).

   The log also says why a device Chrome *did* find is not used. That is how
   the interop defects fixed with the end-to-end test showed up — `FIDO HID
   device timeout` (INIT reply not accepted), `CBOR parse error from GetInfo
   response …` (map keys out of canonical order), `The device only supports
   the U2F protocol.` (a getInfo field Chrome rejects) — and it is the first
   place to look when a host stops talking to the device.

   To watch the device side at the same time, run the headless probe instead
   of the GUI — it logs every screen change and answers PIN and touch prompts
   by itself: `cargo run -p librepass-sim --example uhid_probe -- --seconds 120`.

This path is exercised end to end by `just e2e` ([e2e/README.md](../e2e/README.md)):
a real Chrome signs up, signs in, and signs in without a username against a
real relying party (anycms-user) while the simulator answers on its virtual
keypad. Verified with Chrome 159 and libfido2 1.17 on Fedora 45 (kernel 7.3).

What Chrome does on this path, as observed there:

- with a single USB authenticator, a request with or without
  `authenticatorAttachment: cross-platform` goes straight to the device — no
  authenticator picker;
- a sign-in without a username shows Chrome's account picker ("Use a saved
  passkey for …"), which needs a click/Enter before the page gets the
  assertion;
- declining on the device (`CTAP2_ERR_OPERATION_DENIED`) makes Chrome ask for
  a PIN ("PIN required — Set up a new PIN for your security key") instead of
  failing the request: onboard PIN mode advertises `clientPin: false`, which
  Chrome reads as "supports clientPIN, no PIN set yet" and treats as a
  built-in-UV device with PIN fallback;
- binding a device that is already registered makes Chrome show "You already
  registered this device" and keep the request open until the dialog is
  closed (then the page gets `InvalidStateError`).

### Notes

- Requires kernel 4.5+ (`UHID_CREATE2` / `UHID_INPUT2`) and `CONFIG_UHID`
  (most desktop kernels enable it).
- The virtual device is visible to `libfido2`, Chromium and any CTAPHID host
  stack like a USB security key.

## macOS — `IOHIDUserDevice` and entitlement

`transport::hid::hid_macos` calls `IOHIDUserDeviceCreateWithProperties` (IOKit,
available since macOS 10.15) through a small Objective-C shim
(`crates/librepass-core/macos/LibrePassHid.{h,m}` compiled by `build.rs` and
linked against `IOKit` + `CoreFoundation`).

Properties passed: `ReportDescriptor`, `VendorID`, `ProductID`,
`PrimaryUsagePage` (`0xF1D0`), `PrimaryUsage` (`0x01`), `Product`,
`Manufacturer`, `Transport`, `VersionNumber`.

Host → device reports arrive through `IOHIDUserDeviceRegisterSetReportBlock`
(the OS calls `IOHIDDeviceSetReport`); device → host replies are sent with
`IOHIDUserDeviceHandleReportWithTimeStamp` on a private dispatch queue. The
device is cancelled/destroyed cleanly on shutdown or drop.

### Entitlement requirement

On modern macOS, `IOHIDUserDeviceCreateWithProperties` returns `NULL` for
processes that are **not** signed with Apple's restricted entitlement:

```
com.apple.developer.hid.virtual.device
```

This entitlement must be granted by Apple (request through the Developer
portal for a Developer ID / App Store distribution). Without it, LibrePass
reports:

```
IOHIDUserDeviceCreateWithProperties failed: macOS only allows user-space
virtual HID devices for processes signed with the
com.apple.developer.hid.virtual.device entitlement ...
```

and suggests `--transport tcp` or the CLI commands. `librepass doctor` shows
the same message, `librepass run --transport hid` exits with status 1.

To ship a HID-capable macOS build: enable `com.apple.developer.hid.virtual.device`
in the app's entitlements, sign with a Developer ID that carries the
entitlement, and run `librepass run --transport hid`. No code changes are
needed — the shim already calls the right API.

### Alternative for browsers without the entitlement

Browsers do not expose raw HID access to web pages through third-party
processes on macOS; the OS WebAuthn stack is what talks to FIDO keys. Without
the virtual-HID entitlement, use:

- `librepass run --transport tcp` together with a host integration / test
  client speaking CTAPHID over TCP, or
- the `register` / `login` / `verify-assertion` simulation commands to test
  relying-party (RP) backends directly with browser-shaped JSON.

## Browser extension bridge (macOS / Windows / Linux, no signing)

Because browsers expose no way to target a TCP CTAPHID transport from
`navigator.credentials`, the repo ships a Manifest V3 extension
(`extensions/chrome`) plus a native-messaging helper (`librepass-bridge`)
that together act as a browser-side WebAuthn shim:

- `page-shim.js` (MAIN world) overrides `navigator.credentials.create/get`
  for `publicKey` requests; `content.js` stamps the real page origin;
  `background.js` talks to `librepass-bridge`; the helper speaks CTAPHID to
  `librepass run --transport tcp` (or the desktop app's `--tcp`) and returns
  browser-shaped `PublicKeyCredential` JSON. RP servers verify it normally.
- This is **not** a virtual HID device: it does not make Chrome's native
  WebAuthn picker appear and does not cover conditional mediation (passkey
  autofill), cross-origin iframes or workers. ES256 only.
- Installation: build `librepass-bridge`, run `extensions/chrome/install-native-host.sh`
  (macOS/Linux) or `.ps1` (Windows), load `extensions/chrome` unpacked, start
  LibrePass with `--tcp 127.0.0.1:3210` (desktop) or `librepass run --transport tcp`
  (after `librepass pin onboard` once). Full details in
  [extensions/chrome/README.md](../extensions/chrome/README.md).
- On macOS this avoids Apple's `com.apple.developer.hid.virtual.device`
  entitlement; on Windows it avoids a signed VHF kernel driver. Both still
  support `--transport tcp` for raw CTAPHID clients.

## Windows — TCP transport and VHF roadmap

Windows provides no user-mode API to create an arbitrary virtual HID device:

- **VHF (Virtual HID Framework)** is a kernel-mode framework; a driver
  exposing the FIDO HID device must be KMDF/VHF-based and **signed**
  (attestation or WHQL). LibrePass therefore does not ship a fake HID backend
  on Windows: `--transport hid` returns a clear `Unsupported` error with the
  advice to use TCP or the CLI simulation.
- **`librepass run --transport tcp`** works on Windows exactly as on Linux and
  macOS (same 64-byte CTAPHID report frames over a TCP socket). This is the
  supported way to run the persistent authenticator on Windows.
- All offline commands (`register`, `login`, `verify-assertion`, `list`,
  `info`, `vault`, `reset`, `doctor`, `demo`) are fully functional.

A future signed VHF bridge driver (kernel driver ↔ LibrePass user-mode process,
e.g. over a named pipe) would make the authenticator appear as a USB FIDO key
to Windows Hello, Chromium and Firefox; see [roadmap.md](roadmap.md).

## Desktop simulator (`librepass-sim`)

`librepass-sim` is a GPUI application (`gpui-kit` 1.0) and builds on the same
three OSes as the rest of the workspace:

| OS | Build | Notes |
|----|-------|-------|
| macOS | Builds and runs (Apple Silicon / Intel) | verified on macOS |
| Windows | `cargo check --target x86_64-pc-windows-msvc` passes on macOS when `llvm-rc` is on `PATH` (GPUI embeds a manifest resource); build natively on Windows | Windows GPUI backend (`gpui-platform-windows`) |
| Linux | type-checked on a Linux host with the GPUI system dependencies (X11/Wayland, xkbcommon, Vulkan/GL headers) | `cargo check --target x86_64-unknown-linux-gnu` from macOS fails in `gpui-kit`'s native build scripts (no cross C compiler / system libraries) |

The simulator renders the token in its own window and can expose the same
live device to hosts in two ways:

- `--tcp HOST:PORT` — the platform-neutral CTAPHID-over-TCP bridge;
- `--hid` — the platform virtual FIDO HID device (`hid::serve`, sharing the
  simulator's `Arc<Mutex<Device<SimPlatform>>>` with the UI thread). On Linux
  this creates the `/dev/uhid` device described above so Chrome and libfido2
  can use the simulated passkey directly; touch and PIN prompts appear on the
  simulated OLED/keypad. On macOS `--hid` only works on builds carrying the
  virtual-HID entitlement, and on Windows it returns the usual `Unsupported`
  error; the simulator otherwise works unchanged on all three platforms.

The simulator lives in the system tray (`tray-icon` 0.28: `NSStatusItem` on
macOS, notification area on Windows, StatusNotifierItem via `ksni` on Linux —
no GTK dependency):

- closing the window hides it and removes only the window; the view, device
  thread and any `--hid` / `--tcp` transport keep running in the background;
- the tray menu offers **Show LibrePass** (reopens the window bound to the
  same view/device) and **Quit LibrePass**; its tooltip shows the passkey
  count, the HID backend (`HID via linux-uhid` or `HID off`) and the live
  device state when the keypad is prompting or a ceremony is running;
- the simulator console shows the HID status in the `virtual HID` chip and
  the TCP bridge in the `TCP bridge` chip;
- if the tray cannot be created, closing the window quits the app as before.

## Product GUI (`librepass-desktop`)

`librepass-desktop` is the product front-end (design:
[design/product-gui.md](design/product-gui.md)) built with GPUI + `gpui-kit`.
It reuses `librepass-runtime` with `ProductPlatform`: interactive touch/PIN
prompts are surfaced as native in-app approval and PIN-entry modals instead
of the simulator's virtual keypad/OLED. On Linux it exposes the virtual FIDO
HID device by default (same `/dev/uhid` backend and udev rule as the
simulator; missing permission is a warning and the window still runs),
so Chrome / libfido2 can drive registration and sign-in with the product UI.
`--tcp` enables the CTAPHID-over-TCP bridge on every OS. Closing the window
hides it to the tray (menu: 打开 LibrePass / 退出 LibrePass); the tooltip shows
passkey count, transport and pending-prompt state. Recipes:
`just desktop`, `just desktop-fresh`, `just desktop-tcp 3210`,
`just desktop-hid`.

## Data directories

| OS | Default data dir |
|----|------------------|
| Linux | `$XDG_DATA_HOME/librepass` or `~/.local/share/librepass` |
| macOS | `~/Library/Application Support/librepass` |
| Windows | `%APPDATA%\librepass` |

Override with `--data-dir` or `LIBREPASS_DATA_DIR`. The vault is stored as
`vault.dat` in that directory; on Unix it is created with mode `0600`.

## Presence prompts

| Mode | Behaviour |
|------|-----------|
| `auto` | Touch confirmations are approved automatically (tests, demos) |
| `ask` | Prints a prompt on the terminal: **Enter** approves, `no`/`n`/`cancel` declines |
| `deny` | Every touch request is refused (exercises denial paths) |

Presence mode is per command (`--presence`) and defaults to `auto` for the
simulation commands and `ask` for `run` (with `--transport tcp` the prompt
appears on the daemon's controlling terminal).
## Onboard PIN prompts

`Prompt::Pin` (onboard PIN, `uv = true` with the vault in onboard PIN mode —
see `librepass pin onboard`) is answered on every OS by a CLI responder
thread:

* with `--pin PIN` or `LIBREPASS_PIN`, the configured PIN answers each prompt
  (`SetFirst` and `ConfirmNew` both receive it, so provisioning works
  non-interactively);
* otherwise the prompt is printed on stderr and the PIN is read without echo
  when stdin is a TTY (`rpassword`: termios on Unix, console mode on Windows),
  or one line per prompt when stdin is piped (`librepass pin change` can be
  scripted this way).

Under `run --presence ask` the touch prompt and the PIN prompt share stdin; the
presence thread skips reads while a PIN prompt is pending and releases the
stdin lock between reads, so both respond in the same daemon session. Without
`--pin`, PIN prompts on a daemon need a terminal attached to its stdin.
