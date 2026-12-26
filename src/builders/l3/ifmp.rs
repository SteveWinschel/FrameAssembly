//! Ipsilon Flow Management Protocol (IFMP) (`ifmp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 1953 (IANA 101).

use alloc::vec::Vec;

use crate::ast::IfmpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ifmp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08];

/// Builds a `ifmp` wire payload from `spec` and `payload_bytes`.
pub fn build_ifmp_payload(
    _ctx: &WireContext<'_>,
    spec: &IfmpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let extra = if spec.flowid.is_some() { 4 } else { 0 };
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + extra + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.version {
        body[0] = v;
    }
    if let Some(v) = spec.optype {
        body[1] = v;
    }
    if let Some(v) = spec.reserved {
        body[2..4].copy_from_slice(&v.to_be_bytes());
    }
    let msglen = spec
        .msglen
        .and_then(|m| u16::try_from(m).ok())
        .unwrap_or(if spec.flowid.is_some() { 12 } else { 8 });
    body[6..8].copy_from_slice(&msglen.to_be_bytes());
    if let Some(fid) = spec.flowid {
        body.extend_from_slice(&fid.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
