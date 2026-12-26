//! Reliable UDP (RUDP, draft-ietf-sigtran-reliable-udp) (`rudp`) Layer 7 wire payload builder.
//!
//! Standard: draft-ietf-sigtran-reliable-udp-00 (Cisco/Bova RUDP).

use alloc::vec::Vec;

use crate::ast::RudpSpec;
use crate::builders::WireContext;

/// Default 6-byte RUDP payload placeholder.
pub(crate) const DEFAULT_DATA: [u8; 6] = [0x00; 6];

/// Builds a `rudp` wire payload from `spec` and `payload_bytes`.
pub fn build_rudp_payload(
    _ctx: &WireContext<'_>,
    spec: &RudpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(&DEFAULT_DATA);
    let hlen = spec.hlen.unwrap_or(6).max(6);
    let extra = usize::from(hlen - 6);
    let mut body = Vec::with_capacity(usize::from(hlen) + data.len() + payload_bytes.len());
    body.push(spec.flags.unwrap_or(0x80));
    body.push(hlen);
    body.push(spec.seqno.unwrap_or(1));
    body.push(spec.ackno.unwrap_or(0));
    body.extend_from_slice(&spec.checksum.unwrap_or(0).to_be_bytes());
    body.resize(body.len() + extra, 0x00);
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
