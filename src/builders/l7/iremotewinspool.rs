//! MS-PAR IRemoteWinspool Print Spooler (`iremotewinspool`) Layer 7 wire payload builder.
//!
//! Standard: MS-PAR (UUID 76f03f96-cdfd-44fc-a22c-64950a001209).

use alloc::vec::Vec;

use crate::ast::IremotewinspoolSpec;
use crate::builders::WireContext;
use crate::builders::carriers::build_dcerpc_cl_v4;

/// Default zero-modifier `iremotewinspool` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x04, 0x00, 0x20, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x96, 0x3F, 0xF0, 0x76, 0xFD, 0xCD, 0xFC, 0x44,
    0xA2, 0x2C, 0x64, 0x95, 0x0A, 0x00, 0x12, 0x09, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default DCE/RPC connectionless v4 PDU type (`0`).
pub(crate) const DEFAULT_PTYPE: u8 = 0x00;

/// Default DCE/RPC connectionless v4 `flags1` byte (`0x20`).
pub(crate) const DEFAULT_FLAGS1: u8 = 0x20;

/// Default DCE/RPC connectionless v4 `flags2` byte (`0x00`).
pub(crate) const DEFAULT_FLAGS2: u8 = 0x00;

/// Default `iremotewinspool` object UUID in Microsoft mixed-endian wire order.
pub(crate) const DEFAULT_OBJID: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default `iremotewinspool` interface UUID (`76f03f96-cdfd-44fc-a22c-64950a001209`) in Microsoft mixed-endian wire order.
pub(crate) const DEFAULT_IF_UUID: [u8; 16] = [
    0x96, 0x3F, 0xF0, 0x76, 0xFD, 0xCD, 0xFC, 0x44, 0xA2, 0x2C, 0x64, 0x95, 0x0A, 0x00, 0x12, 0x09,
];

/// Default `iremotewinspool` activity UUID (`11111111-1111-1111-1111-111111111111`) in Microsoft mixed-endian wire order.
pub(crate) const DEFAULT_ACTID: [u8; 16] = [
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
];

/// Default `iremotewinspool` packed little-endian interface version (`1.0`).
pub(crate) const DEFAULT_IF_VER: u32 = 0x00000001;

/// Default `iremotewinspool` activity sequence number (`1`).
pub(crate) const DEFAULT_SEQNUM: u32 = 1;

/// Default `iremotewinspool` operation number (`0`).
pub(crate) const DEFAULT_OPNUM: u16 = 0;

/// Parses a dashed, contiguous, or braced UUID string into 16 Microsoft mixed-endian wire bytes.
fn parse_uuid_le(raw: &str) -> Option<[u8; 16]> {
    let trimmed = raw.trim().trim_matches(['{', '}']);
    let mut hex = [0u8; 32];
    let mut len = 0usize;
    for byte in trimmed.bytes() {
        if byte == b'-' {
            continue;
        }
        if !byte.is_ascii_hexdigit() || len >= 32 {
            return None;
        }
        if let Some(slot) = hex.get_mut(len) {
            *slot = byte;
            len += 1;
        }
    }
    if len != 32 {
        return None;
    }
    let mut raw_bytes = [0u8; 16];
    let (pairs, _) = hex.as_chunks::<2>();
    for (pair, slot) in pairs.iter().zip(raw_bytes.iter_mut()) {
        let pair_str = core::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(pair_str, 16).ok()?;
    }
    Some([
        raw_bytes[3],
        raw_bytes[2],
        raw_bytes[1],
        raw_bytes[0],
        raw_bytes[5],
        raw_bytes[4],
        raw_bytes[7],
        raw_bytes[6],
        raw_bytes[8],
        raw_bytes[9],
        raw_bytes[10],
        raw_bytes[11],
        raw_bytes[12],
        raw_bytes[13],
        raw_bytes[14],
        raw_bytes[15],
    ])
}

/// Parses a `"major.minor"` interface version string into packed little-endian `major | minor << 16`.
fn parse_if_ver(raw: &str, default_ver: u32) -> u32 {
    let trimmed = raw.trim();
    if let Some((maj_s, min_s)) = trimmed.split_once('.') {
        if let (Ok(maj), Ok(min)) = (maj_s.parse::<u16>(), min_s.parse::<u16>()) {
            u32::from(maj) | (u32::from(min) << 16)
        } else {
            default_ver
        }
    } else if let Ok(maj) = trimmed.parse::<u16>() {
        u32::from(maj)
    } else {
        default_ver
    }
}

/// Builds a `iremotewinspool` wire payload from `spec` and `payload_bytes`.
pub fn build_iremotewinspool_payload(
    _ctx: &WireContext<'_>,
    spec: &IremotewinspoolSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let default_stub = DEFAULT_BODY.get(80..).unwrap_or(&[]);
    let if_uuid = spec
        .ifuuid
        .and_then(parse_uuid_le)
        .unwrap_or(DEFAULT_IF_UUID);
    let if_ver = spec
        .ifver
        .map_or(DEFAULT_IF_VER, |v| parse_if_ver(v, DEFAULT_IF_VER));
    let opnum = spec.opnum.unwrap_or(DEFAULT_OPNUM);

    let mut out = build_dcerpc_cl_v4(
        DEFAULT_PTYPE,
        DEFAULT_FLAGS1,
        if_uuid,
        if_ver,
        opnum,
        DEFAULT_SEQNUM,
        default_stub,
    );
    if let Some(slot) = out.get_mut(3) {
        *slot = DEFAULT_FLAGS2;
    }
    if let Some(slot) = out.get_mut(8..24) {
        slot.copy_from_slice(&DEFAULT_OBJID);
    }
    if let Some(slot) = out.get_mut(40..56) {
        slot.copy_from_slice(&DEFAULT_ACTID);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
