# Platform support

LibrePass builds for Linux, macOS and Windows. The **protocol stack, encrypted
vault, WebAuthn simulation and TCP transport behave identically on all three**.
Only the virtual FIDO HID transport depends on OS support:

| OS | Virtual HID backend | Status | Recommended path |
|----|---------------------|--------|------------------|
| Linux | `/dev/uhid` (kernel UHID) | **Works** with root or a udev rule | `librepass run --transport hid` |
| macOS | `IOHIDUserDevice` (IOKit) | Requires Apple-issued entitlement `com.apple.developer.hid.virtual.device`; fails with an explanatory error on unsigned builds | `--transport tcp` or CLI simulation; HID with entitlement (see below) |
| Windows | none in user mode (VHF is kernel-mode, drivers must be signed) | **Unsupported** (explicit error) | `--transport tcp` or CLI simulation |

`librepass doctor` probes the environment (including an actual attempt to
create the virtual HID device) and reports exactly what works on the current
machine.

## Linux — `/dev/uhid`

`transport::hid::hid_linux` opens `/dev/uhid` and emits a `UHID_CREATE2` event
describing a FIDO HID device:

- name `LibrePass Virtual Passkey`, bus `BUS_USB`, VID `0x1209` (pid.codes),
  PID `0x0003`;
- report descriptor: usage page `0xF1D0` (FIDO Alliance), usage `0x01`,
  64-byte input + 64-byte output reports, no report IDs — the same descriptor
  as the LibreKey hardware and standard FIDO keys;
- host OUTPUT reports arrive as `UHID_OUTPUT` events, device replies are sent
  as `UHID_INPUT2` events; `UHID_DESTROY` is emitted on shutdown.

All structures are `__packed__` and match `include/uapi/linux/uhid.h`.

### Permissions

`/dev/uhid` is normally root-only. Either run as root, or grant access with a
udev rule:

```sh
# /etc/udev/rules.d/60-librepass-uhid.rules
KERNEL=="uhid", TAG+="uaccess"
```

then `udevadm control --reload-rules && udevadm trigger` and replug the
session (or add your user to a group that can write `/dev/uhid`).

If `/dev/uhid` cannot be opened, `librepass run --transport hid` prints an
error explaining that root or a udev rule is required.

### Notes

- Requires kernel 4.5+ (`UHID_CREATE2` / `UHID_INPUT2`).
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

The simulator does not need any of the virtual HID backends: it renders the
token in its own window and optionally serves the device over the plain TCP
CTAPHID bridge, which is platform-neutral. Input is handled by GPUI key events
and mouse clicks, so the same code path works on all three platforms.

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
presence thread releases the stdin lock between reads so both respond in the
same daemon session. Without `--pin`, PIN prompts on a daemon need a terminal
attached to its stdin.
