//! Direct Message Profile (STANAG 4406 Annex E) (`dmp`) wire payload builder.
//!
//! Standard: NATO STANAG 4406 Annex E (UDP `5031`).

use crate::ast::DmpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default zero-modifier `dmp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xe8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 14-byte zero payload tail.
const DEFAULT_DATA: &[u8] = &[0; 14];

/// Parses a DMP content type keyword or numeric byte.
fn parse_content_type(val: &str) -> u8 {
    match val {
        "message" => 0,
        "report" => 1,
        "notif" => 2,
        "ack" => 3,
        other => other.parse::<u8>().unwrap_or(0) & 0x03,
    }
}

/// Parses a DMP message type keyword.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "operation" => 0,
        "project" => 1,
        "exercise" => 2,
        "drill" => 3,
        _ => 0,
    }
}

/// Parses a DMP precedence keyword.
fn parse_prec(val: &str) -> u8 {
    match val {
        "deferred" => 0,
        "routine" => 1,
        "priority" => 2,
        "immediate" => 3,
        "flash" => 4,
        "override" => 5,
        _ => 0,
    }
}

/// Builds a `dmp` wire payload from `spec` and `payload_bytes`.
pub fn build_dmp_payload(
    _ctx: &WireContext<'_>,
    spec: &DmpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x07;
    let hopcount = spec.hopcount.unwrap_or(0) & 0x07;
    let addr_ext = u8::from(spec.addrencoding.unwrap_or("direct") == "extended");
    let use_csum = u8::from(spec.usechecksum.unwrap_or(false));
    let ctype = spec.contenttype.map_or(0, parse_content_type);
    let msgid = spec.msgid.unwrap_or(0);
    let subtime = spec.subtime.unwrap_or(0);
    let msgtype = spec.msgtype.map_or(0, parse_msgtype);
    let prec = spec.precedence.map_or(0, parse_prec);
    let secclass = spec.secclass.unwrap_or(0) & 0x07;
    let secpolicy = spec.secpolicy.unwrap_or(0) & 0x07;
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);

    let mut out = Vec::with_capacity(18 + data.len() + payload_bytes.len());
    out.push(0xE8); // DMP envelope identifier bits (0x1D << 3)
    out.push((version << 4) | hopcount);
    out.push((addr_ext << 4) | (use_csum << 3) | ctype);
    out.extend_from_slice(&msgid.to_be_bytes());
    out.extend_from_slice(&subtime.to_be_bytes());
    out.push((msgtype << 4) | prec);
    out.push((secclass << 4) | secpolicy);
    out.resize(18, 0);
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
