//! IP Encapsulation Header (RFC 1241) (`rfc1241encap`) Layer 3 wire payload builder.
//!
//! Standard: RFC 1241 (IANA 98).

use alloc::vec::Vec;

use crate::ast::Rfc1241encapSpec;
use crate::builders::WireContext;
use crate::builders::carriers::internet_checksum;

/// Default zero-modifier `rfc1241encap` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x18, 0x10, 0xE7, 0xEE, 0x00, 0x00, 0x00, 0x01, 0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00,
    0x40, 0x3B, 0x66, 0xAC, 0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02,
];

/// Builds a `rfc1241encap` wire payload from `spec` and `payload_bytes`.
pub fn build_rfc1241encap_payload(
    _ctx: &WireContext<'_>,
    spec: &Rfc1241encapSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let hdrlen = spec.hdrlen.unwrap_or(8) & 0x0F;
    let mtype = spec.mtype.unwrap_or(1) & 0x0F;
    let reason = spec.reason.unwrap_or(0) & 0x0F;
    let flowid = spec.flowid.unwrap_or(1);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.push((version << 4) | hdrlen);
    body.push((mtype << 4) | reason);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&flowid.to_be_bytes());
    let csum = match spec.checksum {
        Some(c) if c != 0 => c,
        _ => internet_checksum(&body[..8]),
    };
    body[2..4].copy_from_slice(&csum.to_be_bytes());
    body.extend_from_slice(&DEFAULT_BODY[8..]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
