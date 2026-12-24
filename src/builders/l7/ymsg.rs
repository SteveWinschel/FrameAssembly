//! Yahoo! Messenger Protocol (YMSG) (`ymsg`) wire payload builder.
//!
//! Standard: Yahoo! Messenger YMSG v9–v20 (TCP 5050).

use alloc::string::ToString;
use alloc::vec::Vec;

use crate::ast::YmsgSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ymsg` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x59, 0x4d, 0x53, 0x47, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x57, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Appends one YMSG key/value pair terminated by `0xC0 0x80` delimiters.
fn push_kv(out: &mut Vec<u8>, key: u16, val: &str) {
    out.extend_from_slice(key.to_string().as_bytes());
    out.extend_from_slice(&[0xc0, 0x80]);
    out.extend_from_slice(val.as_bytes());
    out.extend_from_slice(&[0xc0, 0x80]);
}

/// Builds a `ymsg` wire payload from `spec` and `payload_bytes`.
pub fn build_ymsg_payload(
    _ctx: &WireContext<'_>,
    spec: &YmsgSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == YmsgSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut kv = Vec::new();
    if let Some(v) = spec.sender
        && !v.is_empty()
    {
        push_kv(&mut kv, 1, v);
    }
    if let Some(v) = spec.recipient
        && !v.is_empty()
    {
        push_kv(&mut kv, 5, v);
    }
    if let Some(v) = spec.msgtext
        && !v.is_empty()
    {
        push_kv(&mut kv, 14, v);
    }
    if let Some(v) = spec.challenge
        && !v.is_empty()
    {
        push_kv(&mut kv, 94, v);
    }
    if let Some(pk) = spec.pairkey
        && pk != 0
        && let Some(pv) = spec.pairval
    {
        push_kv(&mut kv, pk, pv);
    }

    let mut out = Vec::with_capacity(20 + kv.len() + payload_bytes.len());
    out.extend_from_slice(b"YMSG");
    out.extend_from_slice(&spec.ymsgver.unwrap_or(16).to_be_bytes());
    out.extend_from_slice(&spec.vendor.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&(kv.len() as u16).to_be_bytes());
    out.extend_from_slice(&spec.service.unwrap_or(87).to_be_bytes());
    out.extend_from_slice(&spec.status.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&kv);
    out.extend_from_slice(payload_bytes);
    out
}
