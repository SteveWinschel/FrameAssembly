//! Inter-Domain Policy Routing Protocol (IDPR) (`idpr`) Layer 3 wire payload builder.
//!
//! Standard: RFC 1479 (IANA 35).

use alloc::vec::Vec;

use crate::ast::IdprSpec;
use crate::builders::WireContext;

/// Builds a `idpr` wire payload from `spec` and `payload_bytes`.
pub fn build_idpr_payload(
    _ctx: &WireContext<'_>,
    spec: &IdprSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let mtype = spec.mtype.unwrap_or(0);
    let msglen = spec.msglen.unwrap_or(8);
    let pathid = spec.pathid.unwrap_or(1);
    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.push(version);
    body.push(mtype);
    body.extend_from_slice(&msglen.to_be_bytes());
    body.extend_from_slice(&pathid.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
