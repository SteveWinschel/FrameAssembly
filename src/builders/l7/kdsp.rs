//! Kismet Drone/Server Protocol (`kdsp`) Layer 7 wire payload builder.
//!
//! Standard: Kismet Drone/Server Binary Protocol (KDSP, TCP 2502).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::KdspSpec;
use crate::builders::WireContext;

/// Appends one KDSP TLV `[tag: u8, len: u16 BE, value...]`.
fn push_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    let len = u16::try_from(value.len()).unwrap_or(u16::MAX);
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&value[..usize::from(len)]);
}

/// Appends a UTF-8 string KDSP TLV after unescaping `.frasm` escapes.
fn push_str_tlv(out: &mut Vec<u8>, tag: u8, raw: &str) {
    let dec = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    push_tlv(out, tag, dec.as_bytes());
}

/// Builds a `kdsp` 12-byte wire header plus optional metadata TLVs and `payload_bytes`.
pub fn build_kdsp_payload(
    _ctx: &WireContext<'_>,
    spec: &KdspSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let command = spec.command.unwrap_or(0);
    let mut tlvs = Vec::new();
    if let Some(v) = spec.kdspver {
        push_tlv(&mut tlvs, 1, &v.to_be_bytes());
    }
    if let Some(s) = spec.serverver {
        push_str_tlv(&mut tlvs, 2, s);
    }
    if let Some(s) = spec.hostname {
        push_str_tlv(&mut tlvs, 3, s);
    }
    if let Some(v) = spec.strflags {
        push_tlv(&mut tlvs, 4, &v.to_be_bytes());
    }
    if let Some(s) = spec.message {
        push_str_tlv(&mut tlvs, 5, s);
    }
    if let Some(v) = spec.freq {
        push_tlv(&mut tlvs, 6, &v.to_be_bytes());
    }
    if let Some(v) = spec.signal {
        push_tlv(&mut tlvs, 7, &v.to_be_bytes());
    }
    if let Some(v) = spec.noise {
        push_tlv(&mut tlvs, 8, &v.to_be_bytes());
    }
    if let Some(v) = spec.channel {
        push_tlv(&mut tlvs, 9, &v.to_be_bytes());
    }

    let tlv_len = u32::try_from(tlvs.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(12 + tlvs.len() + payload_bytes.len());
    out.extend_from_slice(&0xDECA_FBADu32.to_be_bytes());
    out.extend_from_slice(&command.to_be_bytes());
    out.extend_from_slice(&tlv_len.to_be_bytes());
    out.extend_from_slice(&tlvs);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
