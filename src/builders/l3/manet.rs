//! MANET Generalized Packet Format (RFC 5498/5444) (`manet`) Layer 3 wire payload builder.
//!
//! Standard: RFC 5498 / RFC 5444 (IANA 138, UDP 269).

use alloc::vec::Vec;

use crate::ast::ManetSpec;
use crate::builders::WireContext;

/// Builds a `manet` wire payload from `spec` and `payload_bytes`.
pub fn build_manet_payload(
    _ctx: &WireContext<'_>,
    spec: &ManetSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0) & 0x0F;
    let pktflags = spec.pktflags.unwrap_or(8) & 0x0F;
    let pktseq = spec.pktseq.unwrap_or(1);
    let mut body = Vec::with_capacity(3 + payload_bytes.len());
    body.push((version << 4) | pktflags);
    body.extend_from_slice(&pktseq.to_be_bytes());
    if let Some(mt) = spec.msgtype {
        body.push(mt);
    }
    if let Some(tlv) = spec.tlvdata.as_deref() {
        body.extend_from_slice(tlv);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
