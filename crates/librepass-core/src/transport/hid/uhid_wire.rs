//! Pure wire codec for the Linux `uhid` character device.
//!
//! Every constant, struct layout and offset mirrors `include/uapi/linux/uhid.h`
//! (all structs are `__packed__`, native endian, the event payload starts at
//! byte 4 right after the `u32 type`). The kernel accepts short writes — the
//! rest of the struct is zero-filled — and may return short reads, which
//! callers must interpret as zero-extended.
//!
//! Keeping this codec free of `libc` / file descriptors makes it unit-testable
//! on any host (the macOS CI machines included), while `hid_linux.rs` only
//! deals with `/dev/uhid` I/O.

#![allow(dead_code)]

pub const UHID_DESTROY: u32 = 1;
pub const UHID_START: u32 = 2;
pub const UHID_STOP: u32 = 3;
pub const UHID_OPEN: u32 = 4;
pub const UHID_CLOSE: u32 = 5;
pub const UHID_OUTPUT: u32 = 6;
pub const UHID_GET_REPORT: u32 = 9;
pub const UHID_GET_REPORT_REPLY: u32 = 10;
pub const UHID_CREATE2: u32 = 11;
pub const UHID_INPUT2: u32 = 12;
pub const UHID_SET_REPORT: u32 = 13;
pub const UHID_SET_REPORT_REPLY: u32 = 14;

/// `enum uhid_report_type` (used by `UHID_OUTPUT` events).
pub const UHID_FEATURE_REPORT: u8 = 0;
pub const UHID_OUTPUT_REPORT: u8 = 1;
pub const UHID_INPUT_REPORT: u8 = 2;

pub const UHID_DATA_MAX: usize = 4096;
pub const BUS_USB: u16 = 0x03;
/// Length of one CTAPHID report (the FIDO HID report size).
pub const HID_PACKET_SIZE: usize = 64;

/// Biggest event this codec handles (`uhid_event` with a full 4096-byte
/// `data` array plus 8 bytes of header fields).
pub const UHID_EVENT_SIZE: usize = 4 + 8 + UHID_DATA_MAX;

const EVENT_TYPE: usize = 4;

// `uhid_create2_req` payload offsets (relative to the payload start).
const OFF_NAME: usize = 0;
const OFF_PHYS: usize = 128;
const OFF_UNIQ: usize = 192;
const OFF_RD_SIZE: usize = 256;
const OFF_BUS: usize = 258;
const OFF_VENDOR: usize = 260;
const OFF_PRODUCT: usize = 264;
const OFF_VERSION: usize = 268;
const OFF_COUNTRY: usize = 272;
const OFF_RD_DATA: usize = 276;
const NAME_LEN: usize = 128;
const PHYS_LEN: usize = 64;
const UNIQ_LEN: usize = 64;

// `uhid_output_req` payload offsets.
const OUTPUT_DATA: usize = 0;
const OUTPUT_SIZE: usize = UHID_DATA_MAX;
const OUTPUT_RTYPE: usize = UHID_DATA_MAX + 2;

// `uhid_input2_req` payload offsets.
const INPUT2_SIZE: usize = 0;
const INPUT2_DATA: usize = 2;

// `uhid_get_report_req` payload offsets.
const GET_REPORT_ID: usize = 0;
const GET_REPORT_RNUM: usize = 4;
const GET_REPORT_RTYPE: usize = 5;

// `uhid_get_report_reply_req` payload offsets.
const GET_REPORT_REPLY_ID: usize = 0;
const GET_REPORT_REPLY_ERR: usize = 4;
const GET_REPORT_REPLY_SIZE: usize = 6;
const GET_REPORT_REPLY_DATA: usize = 8;

// `uhid_set_report_req` payload offsets.
const SET_REPORT_ID: usize = 0;
const SET_REPORT_RNUM: usize = 4;
const SET_REPORT_RTYPE: usize = 5;
const SET_REPORT_SIZE: usize = 6;
const SET_REPORT_DATA: usize = 8;

// `uhid_set_report_reply_req` payload offsets.
const SET_REPORT_REPLY_ID: usize = 0;
const SET_REPORT_REPLY_ERR: usize = 4;

/// Fields of a `UHID_CREATE2` event (see `uhid_create2_req`).
pub struct Create2<'a> {
    pub name: &'a str,
    pub phys: &'a str,
    pub uniq: &'a str,
    pub bus: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u32,
    pub country: u32,
    pub report_descriptor: &'a [u8],
}

fn copy_field(buf: &mut [u8], offset: usize, field_len: usize, src: &[u8]) {
    let n = src
        .len()
        .min(field_len)
        .min(buf.len().saturating_sub(offset));
    buf[offset..offset + n].copy_from_slice(&src[..n]);
}

fn put_bytes(buf: &mut [u8], offset: usize, src: &[u8]) {
    copy_field(buf, offset, src.len(), src);
}

fn put_u16(buf: &mut [u8], offset: usize, value: u16) {
    put_bytes(buf, offset, &value.to_ne_bytes());
}

fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
    put_bytes(buf, offset, &value.to_ne_bytes());
}

/// Read a native-endian `u16` from `buf`, treating bytes past `buf.len()` as
/// zero (the kernel's short-read extension rule).
fn get_u16(buf: &[u8], offset: usize) -> u16 {
    let mut raw = [0u8; 2];
    if offset < buf.len() {
        let n = (buf.len() - offset).min(2);
        raw[..n].copy_from_slice(&buf[offset..offset + n]);
    }
    u16::from_ne_bytes(raw)
}

/// Read a native-endian `u32` from `buf`, zero-extending short reads.
fn get_u32(buf: &[u8], offset: usize) -> u32 {
    let mut raw = [0u8; 4];
    if offset < buf.len() {
        let n = (buf.len() - offset).min(4);
        raw[..n].copy_from_slice(&buf[offset..offset + n]);
    }
    u32::from_ne_bytes(raw)
}

/// Read one `u8` at `offset`, or 0 past the end.
fn get_u8(buf: &[u8], offset: usize) -> u8 {
    buf.get(offset).copied().unwrap_or(0)
}

/// Encode a `UHID_CREATE2` event. Only the meaningful prefix is emitted; the
/// kernel zero-fills the remainder of the struct.
pub fn encode_create2(req: &Create2<'_>) -> Vec<u8> {
    let desc = &req.report_descriptor[..req.report_descriptor.len().min(UHID_DATA_MAX)];
    let payload = OFF_RD_DATA + desc.len();
    let mut event = vec![0u8; EVENT_TYPE + payload];
    put_u32(&mut event, 0, UHID_CREATE2);
    let base = EVENT_TYPE;
    // Each string is a fixed-size, NUL-padded (not necessarily terminated)
    // field; clamp to its own width so one field can never bleed into the next.
    copy_field(&mut event, base + OFF_NAME, NAME_LEN, req.name.as_bytes());
    copy_field(&mut event, base + OFF_PHYS, PHYS_LEN, req.phys.as_bytes());
    copy_field(&mut event, base + OFF_UNIQ, UNIQ_LEN, req.uniq.as_bytes());
    put_u16(&mut event, base + OFF_RD_SIZE, desc.len() as u16);
    put_u16(&mut event, base + OFF_BUS, req.bus);
    put_u32(&mut event, base + OFF_VENDOR, u32::from(req.vendor));
    put_u32(&mut event, base + OFF_PRODUCT, u32::from(req.product));
    put_u32(&mut event, base + OFF_VERSION, req.version);
    put_u32(&mut event, base + OFF_COUNTRY, req.country);
    put_bytes(&mut event, base + OFF_RD_DATA, desc);
    event
}

/// Encode `UHID_DESTROY` (a bare event type).
pub fn encode_destroy() -> [u8; 4] {
    UHID_DESTROY.to_ne_bytes()
}

/// Encode `UHID_INPUT2` carrying one 64-byte CTAPHID input report.
pub fn encode_input2(report: &[u8]) -> Vec<u8> {
    let data = &report[..report.len().min(UHID_DATA_MAX)];
    let mut event = vec![0u8; EVENT_TYPE + INPUT2_DATA + data.len()];
    put_u32(&mut event, 0, UHID_INPUT2);
    let base = EVENT_TYPE;
    put_u16(&mut event, base + INPUT2_SIZE, data.len() as u16);
    put_bytes(&mut event, base + INPUT2_DATA, data);
    event
}

/// Encode `UHID_GET_REPORT_REPLY` answering a `UHID_GET_REPORT` by `id`.
pub fn encode_get_report_reply(id: u32, err: u16, data: &[u8]) -> Vec<u8> {
    let data = &data[..data.len().min(UHID_DATA_MAX)];
    let mut event = vec![0u8; EVENT_TYPE + GET_REPORT_REPLY_DATA + data.len()];
    put_u32(&mut event, 0, UHID_GET_REPORT_REPLY);
    let base = EVENT_TYPE;
    put_u32(&mut event, base + GET_REPORT_REPLY_ID, id);
    put_u16(&mut event, base + GET_REPORT_REPLY_ERR, err);
    put_u16(&mut event, base + GET_REPORT_REPLY_SIZE, data.len() as u16);
    put_bytes(&mut event, base + GET_REPORT_REPLY_DATA, data);
    event
}

/// Encode `UHID_SET_REPORT_REPLY` answering a `UHID_SET_REPORT` by `id`.
pub fn encode_set_report_reply(id: u32, err: u16) -> Vec<u8> {
    let mut event = vec![0u8; EVENT_TYPE + SET_REPORT_REPLY_ERR + 2];
    put_u32(&mut event, 0, UHID_SET_REPORT_REPLY);
    let base = EVENT_TYPE;
    put_u32(&mut event, base + SET_REPORT_REPLY_ID, id);
    put_u16(&mut event, base + SET_REPORT_REPLY_ERR, err);
    event
}

/// A decoded event sent by the kernel to user space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEvent<'a> {
    Start,
    Stop,
    Open,
    Close,
    /// `UHID_OUTPUT`: an OUTPUT report from the host. `rtype` is the
    /// `uhid_report_type` byte (normally [`UHID_OUTPUT_REPORT`]).
    Output {
        rtype: u8,
        data: &'a [u8],
    },
    /// `UHID_GET_REPORT`: host wants a report; must be answered with
    /// `UHID_GET_REPORT_REPLY` carrying the same `id`.
    GetReport {
        id: u32,
        rnum: u8,
        rtype: u8,
    },
    /// `UHID_SET_REPORT`: host sets a report; must be answered with
    /// `UHID_SET_REPORT_REPLY` carrying the same `id`.
    SetReport {
        id: u32,
        rnum: u8,
        rtype: u8,
        data: &'a [u8],
    },
    Other(u32),
}

/// Decode one event returned by `read()` on `/dev/uhid`.
///
/// Returns `None` for a buffer shorter than the 4-byte event type.
pub fn decode_host_event(buf: &[u8]) -> Option<HostEvent<'_>> {
    if buf.len() < EVENT_TYPE {
        return None;
    }
    let event_type = get_u32(buf, 0);
    let payload = &buf[EVENT_TYPE..];
    match event_type {
        UHID_START => Some(HostEvent::Start),
        UHID_STOP => Some(HostEvent::Stop),
        UHID_OPEN => Some(HostEvent::Open),
        UHID_CLOSE => Some(HostEvent::Close),
        UHID_OUTPUT => {
            let rtype = get_u8(payload, OUTPUT_RTYPE);
            let size = usize::from(get_u16(payload, OUTPUT_SIZE));
            let data = &payload[OUTPUT_DATA..];
            let len = size.min(UHID_DATA_MAX).min(data.len());
            Some(HostEvent::Output {
                rtype,
                data: &data[..len],
            })
        }
        UHID_GET_REPORT => Some(HostEvent::GetReport {
            id: get_u32(payload, GET_REPORT_ID),
            rnum: get_u8(payload, GET_REPORT_RNUM),
            rtype: get_u8(payload, GET_REPORT_RTYPE),
        }),
        UHID_SET_REPORT => {
            let size = usize::from(get_u16(payload, SET_REPORT_SIZE));
            let data = &payload[SET_REPORT_DATA.min(payload.len())..];
            let len = size.min(UHID_DATA_MAX).min(data.len());
            Some(HostEvent::SetReport {
                id: get_u32(payload, SET_REPORT_ID),
                rnum: get_u8(payload, SET_REPORT_RNUM),
                rtype: get_u8(payload, SET_REPORT_RTYPE),
                data: &data[..len],
            })
        }
        other => Some(HostEvent::Other(other)),
    }
}

/// Extract the CTAPHID report carried by a `UHID_OUTPUT` payload.
///
/// Hosts write an OUTPUT report to the hidraw node in one of two shapes:
/// bare (`ff ff ff ff 86 …`, 64 bytes — libfido2), or preceded by the report
/// number byte (`00 ff ff ff ff 86 …`, 65 bytes — hidapi, Chrome). The FIDO
/// descriptor declares no report IDs, so a longer payload starting with report
/// number `0` is the bare report shifted by one byte and the prefix is
/// dropped. Linux >= 6.3 forwards hidraw writes to `UHID_OUTPUT` unchanged
/// (checked against the v6.3–v6.13 sources and on a 7.3 kernel), so the
/// prefix has to be removed here; without this a Chrome `INIT` is read as
/// channel `0x00ffffff` and every request times out.
///
/// Anything else is used as-is (zero-extended or truncated to 64 bytes).
pub fn output_report(data: &[u8]) -> [u8; HID_PACKET_SIZE] {
    let data = match data {
        [0, rest @ ..] if rest.len() >= HID_PACKET_SIZE => rest,
        data => data,
    };
    let mut report = [0u8; HID_PACKET_SIZE];
    let n = data.len().min(HID_PACKET_SIZE);
    report[..n].copy_from_slice(&data[..n]);
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create2_layout_matches_uapi() {
        let desc = [0x06u8, 0xD0, 0xF1, 0xC0];
        let event = encode_create2(&Create2 {
            name: "LibrePass Virtual Passkey",
            phys: "librepass/uhid0",
            uniq: "LP-0001",
            bus: BUS_USB,
            vendor: 0x1209,
            product: 0x0003,
            version: 1,
            country: 0,
            report_descriptor: &desc,
        });
        assert_eq!(event.len(), 4 + OFF_RD_DATA + desc.len());
        assert_eq!(get_u32(&event, 0), UHID_CREATE2);
        let base = 4;
        let name_end = event[base..base + 128]
            .iter()
            .position(|&b| b == 0)
            .unwrap();
        assert_eq!(&event[base..base + name_end], b"LibrePass Virtual Passkey");
        assert_eq!(
            &event[base + OFF_PHYS..base + OFF_PHYS + 15],
            b"librepass/uhid0"
        );
        assert_eq!(event[base + OFF_PHYS + 15], 0);
        assert_eq!(&event[base + OFF_UNIQ..base + OFF_UNIQ + 7], b"LP-0001");
        assert_eq!(get_u16(&event, base + OFF_RD_SIZE), 4);
        assert_eq!(get_u16(&event, base + OFF_BUS), BUS_USB);
        assert_eq!(get_u32(&event, base + OFF_VENDOR), 0x1209);
        assert_eq!(get_u32(&event, base + OFF_PRODUCT), 0x0003);
        assert_eq!(get_u32(&event, base + OFF_VERSION), 1);
        assert_eq!(get_u32(&event, base + OFF_COUNTRY), 0);
        assert_eq!(&event[base + OFF_RD_DATA..], &desc);
    }

    #[test]
    fn destroy_and_input2_encoding() {
        assert_eq!(encode_destroy(), UHID_DESTROY.to_ne_bytes());
        let report = [0xABu8; 64];
        let event = encode_input2(&report);
        assert_eq!(event.len(), 4 + 2 + 64);
        assert_eq!(get_u32(&event, 0), UHID_INPUT2);
        assert_eq!(get_u16(&event, 4), 64);
        assert_eq!(&event[6..], &report);
    }

    #[test]
    fn decode_output_report_and_truncate_to_size() {
        // Build a kernel-style event by hand: 4096-byte data field, size at
        // payload+4096, rtype at payload+4098.
        let mut event = vec![0u8; 4 + UHID_DATA_MAX + 3];
        put_u32(&mut event, 0, UHID_OUTPUT);
        put_bytes(&mut event, 4, &[0x11, 0x22, 0x33]);
        put_u16(&mut event, 4 + OUTPUT_SIZE, 2);
        event[4 + OUTPUT_RTYPE] = UHID_OUTPUT_REPORT;
        match decode_host_event(&event) {
            Some(HostEvent::Output { rtype, data }) => {
                assert_eq!(rtype, UHID_OUTPUT_REPORT);
                assert_eq!(data, &[0x11, 0x22]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn decode_output_short_read_is_zero_extended() {
        // A short event containing only the type + 5 data bytes: size and
        // rtype read as zero.
        let mut event = vec![0u8; 4 + 5];
        put_u32(&mut event, 0, UHID_OUTPUT);
        put_bytes(&mut event, 4, &[1, 2, 3, 4, 5]);
        assert_eq!(
            decode_host_event(&event),
            Some(HostEvent::Output {
                rtype: 0,
                data: &[],
            })
        );
    }

    #[test]
    fn decode_output_clamps_size_to_available_buffer() {
        let mut full = vec![0u8; 4 + UHID_DATA_MAX + 3];
        put_u32(&mut full, 0, UHID_OUTPUT);
        put_bytes(&mut full, 4, &[9; 128]);
        put_u16(&mut full, 4 + OUTPUT_SIZE, 4000);
        full[4 + OUTPUT_RTYPE] = UHID_OUTPUT_REPORT;
        // Declared size (4000) fits the 4096-byte data field; trailing bytes
        // beyond the 128 written ones are the zero fill of the buffer.
        match decode_host_event(&full) {
            Some(HostEvent::Output { rtype, data }) => {
                assert_eq!(rtype, UHID_OUTPUT_REPORT);
                assert_eq!(data.len(), 4000);
                assert_eq!(&data[..128], &[9; 128]);
                assert!(data[128..].iter().all(|&b| b == 0));
            }
            other => panic!("unexpected {other:?}"),
        }
        // Truncated before the size/rtype fields: both read as zero and no
        // data is exposed (short reads are zero-extended by the kernel ABI).
        match decode_host_event(&full[..4 + 64]) {
            Some(HostEvent::Output { rtype, data }) => {
                assert_eq!(rtype, 0);
                assert!(data.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
        // Size present but rtype byte truncated: rtype reads as zero.
        match decode_host_event(&full[..4 + UHID_DATA_MAX + 2]) {
            Some(HostEvent::Output { rtype, data }) => {
                assert_eq!(rtype, 0);
                assert_eq!(data.len(), 4000);
            }
            other => panic!("unexpected {other:?}"),
        }
        // A declared size smaller than the data field only exposes `size`.
        put_u16(&mut full, 4 + OUTPUT_SIZE, 5);
        match decode_host_event(&full) {
            Some(HostEvent::Output { data, .. }) => assert_eq!(data, &[9; 5]),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// The bare shape written by libfido2.
    #[test]
    fn output_report_accepts_a_bare_ctaphid_packet() {
        let mut packet = [0u8; 64];
        packet[..4].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        packet[4] = 0x86;
        packet[7] = 0xAB;
        packet[63] = 0xCD;
        assert_eq!(output_report(&packet), packet);
    }

    /// The shape written by hidapi / Chrome on kernels >= 6.12, which forward
    /// the report number instead of stripping it in the uhid driver.
    #[test]
    fn output_report_strips_leading_report_number() {
        let mut packet = [0u8; 64];
        packet[..4].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        packet[4] = 0x86;
        packet[5..7].copy_from_slice(&8u16.to_be_bytes());
        packet[7..15].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        packet[63] = 0xEE;
        let mut written = vec![0u8; 65];
        written[0] = 0x00; // report number
        written[1..].copy_from_slice(&packet);
        assert_eq!(output_report(&written), packet);
    }

    /// A 64-byte write whose first byte happens to be zero is a bare packet
    /// with a zero channel id, not a report-number prefix.
    #[test]
    fn output_report_keeps_64_byte_write_with_zero_first_byte() {
        let written = [0u8; 64];
        assert_eq!(output_report(&written), [0u8; 64]);
    }

    /// A non-zero report number is not one this descriptor defines; the
    /// payload is left alone and only clamped to the report size.
    #[test]
    fn output_report_leaves_unknown_report_number_in_place() {
        let mut written = vec![0x01; 65];
        written[1..].fill(0xAB);
        let mut expected = [0u8; 64];
        expected[0] = 0x01;
        expected[1..].fill(0xAB);
        assert_eq!(output_report(&written), expected);
    }

    #[test]
    fn output_report_zero_extends_and_truncates() {
        assert_eq!(output_report(&[]), [0u8; 64]);
        let mut expected = [0u8; 64];
        expected[..3].copy_from_slice(&[0xAA, 0xBB, 0xCC]);
        assert_eq!(output_report(&[0xAA, 0xBB, 0xCC]), expected);
        let long = vec![0x5Au8; 100];
        assert_eq!(output_report(&long), [0x5Au8; 64]);
    }

    #[test]
    fn decode_get_and_set_report_requests() {
        let mut get = vec![0u8; 4 + 6];
        put_u32(&mut get, 0, UHID_GET_REPORT);
        put_u32(&mut get, 4 + GET_REPORT_ID, 0xDEAD_BEEF);
        get[4 + GET_REPORT_RNUM] = 0;
        get[4 + GET_REPORT_RTYPE] = 2;
        assert_eq!(
            decode_host_event(&get),
            Some(HostEvent::GetReport {
                id: 0xDEAD_BEEF,
                rnum: 0,
                rtype: 2,
            })
        );

        let mut set = vec![0u8; 4 + 8 + 3];
        put_u32(&mut set, 0, UHID_SET_REPORT);
        put_u32(&mut set, 4 + SET_REPORT_ID, 7);
        set[4 + SET_REPORT_RNUM] = 0;
        set[4 + SET_REPORT_RTYPE] = 4;
        put_u16(&mut set, 4 + SET_REPORT_SIZE, 3);
        put_bytes(&mut set, 4 + SET_REPORT_DATA, &[0xA, 0xB, 0xC]);
        assert_eq!(
            decode_host_event(&set),
            Some(HostEvent::SetReport {
                id: 7,
                rnum: 0,
                rtype: 4,
                data: &[0xA, 0xB, 0xC],
            })
        );
    }

    #[test]
    fn decode_simple_events_and_garbage() {
        for (code, expected) in [
            (UHID_START, HostEvent::Start),
            (UHID_STOP, HostEvent::Stop),
            (UHID_OPEN, HostEvent::Open),
            (UHID_CLOSE, HostEvent::Close),
            (99, HostEvent::Other(99)),
        ] {
            let buf = code.to_ne_bytes();
            assert_eq!(decode_host_event(&buf), Some(expected));
        }
        assert_eq!(decode_host_event(&[]), None);
        assert_eq!(decode_host_event(&[0, 1, 2]), None);
    }

    #[test]
    fn reply_encoders_match_uapi_offsets() {
        let reply = encode_get_report_reply(0x0102_0304, 5, &[0xFE, 0xED]);
        assert_eq!(reply.len(), 4 + 8 + 2);
        assert_eq!(get_u32(&reply, 0), UHID_GET_REPORT_REPLY);
        assert_eq!(get_u32(&reply, 4), 0x0102_0304);
        assert_eq!(get_u16(&reply, 8), 5);
        assert_eq!(get_u16(&reply, 10), 2);
        assert_eq!(&reply[12..], &[0xFE, 0xED]);
        // Empty reply keeps the 8-byte header so `size` is transmitted.
        let empty = encode_get_report_reply(1, 5, &[]);
        assert_eq!(empty.len(), 12);
        assert_eq!(get_u16(&empty, 10), 0);

        let set_reply = encode_set_report_reply(0x1122_3344, 1);
        assert_eq!(set_reply.len(), 4 + 6);
        assert_eq!(get_u32(&set_reply, 0), UHID_SET_REPORT_REPLY);
        assert_eq!(get_u32(&set_reply, 4), 0x1122_3344);
        assert_eq!(get_u16(&set_reply, 8), 1);
    }

    #[test]
    fn encoders_clamp_oversized_payloads() {
        let big = vec![0u8; UHID_DATA_MAX + 100];
        let reply = encode_get_report_reply(1, 0, &big);
        assert_eq!(get_u16(&reply, 10) as usize, UHID_DATA_MAX);
        assert_eq!(reply.len(), 4 + 8 + UHID_DATA_MAX);
        let input = encode_input2(&big);
        assert_eq!(get_u16(&input, 4) as usize, UHID_DATA_MAX);
    }
}
