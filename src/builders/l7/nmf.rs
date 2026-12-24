//! .NET Message Framing Protocol (MC-NMF) (`nmf`) wire payload builder.
//!
//! Standard: Microsoft MS-NMF (TCP `9389`).

use crate::ast::NmfSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses an MC-NMF framing mode keyword or numeric byte.
fn parse_mode(val: &str) -> u8 {
    match val {
        "singletonunsized" => 1,
        "duplex" => 2,
        "simplex" => 3,
        "singletonsized" => 4,
        other => other.parse::<u8>().unwrap_or(2),
    }
}

/// Encodes `val` as a 7-bit base-128 variable-length integer.
fn push_varint(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

/// Builds an `nmf` wire payload from `spec` and `payload_bytes`.
pub fn build_nmf_payload(
    _ctx: &WireContext<'_>,
    spec: &NmfSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + payload_bytes.len());
    let rectype = spec.recordtype.unwrap_or(0);
    if rectype != 0 {
        out.push(rectype);
        if let Some(d) = spec.data.as_deref() {
            if spec.sizedlen.is_some() || rectype == 6 {
                push_varint(&mut out, spec.sizedlen.map_or(d.len(), |v| v as usize));
            }
            out.extend_from_slice(d);
        }
        out.extend_from_slice(payload_bytes);
        return out;
    }

    out.push(0x00); // VersionRecord
    out.push(spec.major.unwrap_or(1));
    out.push(spec.minor.unwrap_or(0));
    out.push(0x01); // ModeRecord
    out.push(spec.mode.map_or(2, parse_mode));
    if let Some(via) = spec.via.filter(|s| !s.is_empty()) {
        out.push(0x02); // ViaRecord
        push_varint(&mut out, via.len());
        out.extend_from_slice(via.as_bytes());
    }
    if let Some(enc) = spec.encoding.filter(|&v| v != 0) {
        out.push(0x03); // KnownEncodingRecord
        out.push(enc);
    }
    if let Some(up) = spec.upgrade.filter(|s| !s.is_empty()) {
        out.push(0x09); // UpgradeRequestRecord
        push_varint(&mut out, up.len());
        out.extend_from_slice(up.as_bytes());
    }
    if spec.endpreamble.unwrap_or(true) {
        out.push(0x0C); // PreambleEndRecord
    }
    out.extend_from_slice(payload_bytes);
    out
}
