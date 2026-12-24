//! Bulk Data Transfer Protocol (NETBLT) (`netblt`) Layer 3 wire payload builder.
//!
//! Standard: RFC 998 (IANA 30).

use alloc::vec::Vec;

use crate::ast::NetbltSpec;
use crate::builders::WireContext;

/// Builds a `netblt` wire payload from `spec` and `payload_bytes`.
pub fn build_netblt_payload(
    _ctx: &WireContext<'_>,
    spec: &NetbltSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let pkttype = spec.pkttype.unwrap_or(0) & 0x0F;
    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.push((version << 4) | pkttype);
    body.push(0);
    body.extend_from_slice(&spec.connid.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.seqnum.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.nbaltack.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.nbdport.unwrap_or(2).to_be_bytes());
    body.extend_from_slice(&spec.nbsport.unwrap_or(1).to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
