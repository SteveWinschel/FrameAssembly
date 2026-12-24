//! Point-to-Point Tunneling Protocol (PPTP) (`pptp`) wire payload builder.
//!
//! Standard: RFC 2637 (TCP `1723`, magic cookie `0x1A2B3C4D`).

use crate::ast::PptpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses a PPTP message type keyword or numeric `u16`.
fn parse_msgtype(val: &str) -> u16 {
    match val {
        "control" => 1,
        "mgmt" => 2,
        other => other.parse::<u16>().unwrap_or(1),
    }
}

/// Parses a PPTP control message type keyword or numeric `u16`.
fn parse_ctrltype(val: &str) -> u16 {
    match val {
        "sccrq" => 1,
        "sccrp" => 2,
        "stopccrq" => 3,
        "stopccrp" => 4,
        "echorq" => 5,
        "echorp" => 6,
        "ocrq" => 7,
        "ocrp" => 8,
        "icrq" => 9,
        "icrp" => 10,
        "ccrq" => 12,
        "cdn" => 13,
        other => other.parse::<u16>().unwrap_or(1),
    }
}

/// Copies a NUL-padded ASCII string into `dst`.
fn write_padded(dst: &mut [u8], text: &str) {
    let b = text.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&b[..n]);
}

/// Builds a `pptp` wire payload from `spec` and `payload_bytes`.
pub fn build_pptp_payload(
    _ctx: &WireContext<'_>,
    spec: &PptpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.map_or(1, parse_msgtype);
    let ctrltype = spec.ctrltype.map_or(1, parse_ctrltype);
    let cookie = spec.cookie.unwrap_or(0x1A2B_3C4D);

    let mut out = if matches!(ctrltype, 5 | 6) {
        let mut v = alloc::vec![0u8; 16];
        v[12..16].copy_from_slice(&u32::from(spec.callid.unwrap_or(1)).to_be_bytes());
        v
    } else if matches!(ctrltype, 12 | 13) {
        let mut v = alloc::vec![0u8; 16];
        v[12..14].copy_from_slice(&spec.callid.unwrap_or(1).to_be_bytes());
        v
    } else {
        let mut v = alloc::vec![0u8; 156];
        v[12..14].copy_from_slice(&spec.version.unwrap_or(0x0100).to_be_bytes());
        v[16..20].copy_from_slice(&spec.framing.unwrap_or(1).to_be_bytes());
        v[20..24].copy_from_slice(&spec.bearer.unwrap_or(1).to_be_bytes());
        v[24..26].copy_from_slice(&spec.maxchannels.unwrap_or(0).to_be_bytes());
        v[26..28].copy_from_slice(&spec.firmware.unwrap_or(0).to_be_bytes());
        write_padded(&mut v[28..92], spec.hostname.unwrap_or("FA"));
        write_padded(&mut v[92..156], spec.vendor.unwrap_or("Vendor"));
        v
    };

    let total_len = out.len() as u16;
    out[0..2].copy_from_slice(&total_len.to_be_bytes());
    out[2..4].copy_from_slice(&msgtype.to_be_bytes());
    out[4..8].copy_from_slice(&cookie.to_be_bytes());
    out[8..10].copy_from_slice(&ctrltype.to_be_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
