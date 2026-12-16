# Architecture

LibrePass is split into two crates that live in one Cargo workspace:

| Crate | Type | Responsibility |
|-------|------|----------------|
| `crates/librepass-core` | library | vault, platform seam, device driver, WebAuthn simulation, transports |
| `crates/librepass-cli` | binary `librepass` | command-line interface |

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
  (`fill_random`, `set_prompt`, `poll_user`). `PresenceMode` selects the policy:
  `Auto` confirms touch prompts immediately, `Deny` always declines,
  `Interactive` waits for a `PresenceSignal` (shared `AtomicBool`/`AtomicU8`)
  that a UI thread — the CLI's stdin prompt or a test — approves or cancels.
- **`device`** — `Device` wraps `librekey_core::router::Router<FileStorage, DesktopPlatform>`.
  - `transact(cid, cmd, payload)` frames a CTAPHID message on the host side,
    pumps `Router::on_report` / `tick` / `next_packet` and reassembles the reply
    (collecting keepalives).
  - `ctap2(cmd, params)` / `get_info()` send CTAP2 commands over CTAPHID_CBOR.
  - `feed_packet` / `poll` / `drain` expose the packet level for long-running
    transports.
  - `frame_message` (host framing), `translate_report` (wire ↔ core report
    convention, see below).
- **`webauthn`** — builds `clientDataJSON`, calls makeCredential/getAssertion
  through the device and returns browser-shaped results:
  `Registration::to_json_value()`, `Assertion::to_json_value()`,
  `parse_attestation_object`, `parse_cose_es256_key` and `verify_assertion`
  (rpIdHash + ES256 signature over `authData || SHA-256(clientDataJSON)`).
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
* Maximum snapshot size is `librekey_core::state::MAX_STATE_LEN` (4096 bytes).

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

## CTAPHID report convention

`librekey-core`'s `Router` and its `hid_cmd` constants use one internal
convention for the type byte (byte 4 of a 64-byte report):

* initialisation packet: bare command id (`INIT = 0x06`, `CBOR = 0x10`, `PING = 0x01`, `ERROR = 0x3F`);
* continuation packet: `0x80 | seq`.

Standard CTAPHID on the wire (browsers, `libfido2`, OS HID stacks, USB
captures) is the opposite:

* initialisation packet: `0x80 | cmd` (`INIT = 0x86`, `CBOR = 0x90`, `PING = 0x81`, `ERROR = 0xBF`);
* continuation packet: bare sequence number (`0x00..=0x7f`).

The two are related by flipping bit 7 of byte 4, and `translate_report()`
applies that flip on every report crossing the boundary. The in-process
`Device::transact` path and `frame_message` work in the core convention;
`transport::tcp` and `transport::hid` speak standard CTAPHID to the outside
world so that the TCP bridge and virtual HID device are byte-compatible with
real host stacks.

## TCP transport

`librepass run --transport tcp` binds a listener (default `127.0.0.1:3210`).
Framing is intentionally trivial: **one 64-byte HID report per frame in each
direction**, identical to what a USB interrupt pipe would carry.

* Each connection runs `handle_connection` on its own thread; all connections
  share one `Arc<Mutex<Device>>` (CTAPHID supports up to four channels on the
  USB link).
* For every received 64-byte report: translate → `feed_packet` → write all
  reports from `poll()`. While the authenticator waits for user presence the
  loop keeps ticking (every 2 ms) so keepalives and the final response are
  forwarded as soon as the user confirms, cancels or the operation times out.

## `librekey-core` reuse

Used directly from `../librekey/crates/librekey-core`:

* `router::{Router, CtapHidLink}` and `platform::{Platform, Prompt, UserEvent, TransportId}`;
* `authenticator::{Authenticator, hid_cmd, BROADCAST_CID, HID_PACKET_SIZE, UP_TIMEOUT_MS}`;
* `ctap2::{CMD_*, AAGUID}`; `state::{State, MAX_STATE_LEN, MAX_CREDENTIALS}`;
* `storage::{Storage, PAGE_SIZE}`; `crypto::{sha256, hmac_sha256, verify_der}`;
* `cbor::{Writer, Reader}`.

LibrePass pins no copy of the protocol: an update in `librekey-core` is picked
up by rebuilding the workspace.