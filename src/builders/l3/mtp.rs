//! Multicast Transport Protocol (MTP) (`mtp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 1301 (IANA 92).

use alloc::vec::Vec;

use crate::ast::MtpSpec;
use crate::builders::WireContext;

/// Builds a `mtp` wire payload from `spec` and `payload_bytes`.
pub fn build_mtp_payload(_ctx: &WireContext<'_>, spec: &MtpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(28 + payload_bytes.len());
    body.push(spec.version.unwrap_or(1));
    body.push(spec.pkttype.unwrap_or(0));
    body.push(spec.modifier.unwrap_or(0));
    body.push(spec.subchan.unwrap_or(0));
    body.extend_from_slice(&spec.srcconn.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.dstconn.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.accept.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.heartbeat.unwrap_or(1000).to_be_bytes());
    body.extend_from_slice(&[0u8; 4]);
    body.extend_from_slice(&spec.windowval.unwrap_or(16).to_be_bytes());
    body.extend_from_slice(&spec.retention.unwrap_or(10).to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
