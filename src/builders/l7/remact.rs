//! MS-DCOM IRemoteActivation (`remact`) Layer 7 wire payload builder.
//!
//! Standard: (MS-DCOM) §3.1.2.5.3.

use alloc::vec::Vec;

use crate::ast::RemactSpec;
use crate::builders::WireContext;
use crate::builders::carriers::build_dcerpc_cl_v4;

/// Default zero-modifier `remact` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x04, 0x00, 0x20, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xB8, 0x4A, 0x9F, 0x4D, 0x1C, 0x7D, 0xCF, 0x11,
    0x86, 0x1E, 0x00, 0x20, 0xAF, 0x6E, 0x7C, 0x57, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33,
    0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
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

/// Default `remact` object UUID in Microsoft mixed-endian wire order.
pub(crate) const DEFAULT_OBJID: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default `remact` interface UUID (`4d9f4ab8-7d1c-11cf-861e-0020af6e7c57`) in Microsoft mixed-endian wire order.
pub(crate) const DEFAULT_IF_UUID: [u8; 16] = [
    0xB8, 0x4A, 0x9F, 0x4D, 0x1C, 0x7D, 0xCF, 0x11, 0x86, 0x1E, 0x00, 0x20, 0xAF, 0x6E, 0x7C, 0x57,
];

/// Default `remact` activity UUID (`11111111-2222-3333-4444-555555555555`) in Microsoft mixed-endian wire order.
pub(crate) const DEFAULT_ACTID: [u8; 16] = [
    0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
];

/// Default `remact` packed little-endian interface version (`0.0`).
pub(crate) const DEFAULT_IF_VER: u32 = 0x00000000;

/// Default `remact` activity sequence number (`1`).
pub(crate) const DEFAULT_SEQNUM: u32 = 1;

/// Default `remact` operation number (`0`).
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

/// Builds a `remact` wire payload from `spec` and `payload_bytes`.
pub fn build_remact_payload(
    _ctx: &WireContext<'_>,
    spec: &RemactSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let default_stub = DEFAULT_BODY.get(80..).unwrap_or(&[]);
    let stub = spec.stubhex.as_deref().unwrap_or(default_stub);
    let ptype = spec.ptype.unwrap_or(DEFAULT_PTYPE);
    let flags1 = spec.flags1.unwrap_or(DEFAULT_FLAGS1);
    let flags2 = spec.flags2.unwrap_or(DEFAULT_FLAGS2);
    let if_uuid = spec
        .ifuuid
        .and_then(parse_uuid_le)
        .unwrap_or(DEFAULT_IF_UUID);
    let if_ver = spec
        .ifver
        .map_or(DEFAULT_IF_VER, |v| parse_if_ver(v, DEFAULT_IF_VER));
    let opnum = spec.opnum.unwrap_or(DEFAULT_OPNUM);
    let seqnum = spec.seqnum.unwrap_or(DEFAULT_SEQNUM);
    let actid = spec.actid.and_then(parse_uuid_le).unwrap_or(DEFAULT_ACTID);
    let objid = spec.objid.and_then(parse_uuid_le).unwrap_or(DEFAULT_OBJID);

    let mut out = build_dcerpc_cl_v4(ptype, flags1, if_uuid, if_ver, opnum, seqnum, stub);
    if let Some(slot) = out.get_mut(3) {
        *slot = flags2;
    }
    if let Some(slot) = out.get_mut(8..24) {
        slot.copy_from_slice(&objid);
    }
    if let Some(slot) = out.get_mut(40..56) {
        slot.copy_from_slice(&actid);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
