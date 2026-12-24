//! Internet Reliable Transaction Protocol (IRTP) (`irtp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 938 (IANA 28).

use alloc::vec::Vec;

use crate::ast::IrtpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `irtp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `irtp` wire payload from `spec` and `payload_bytes`.
pub fn build_irtp_payload(
    _ctx: &WireContext<'_>,
    spec: &IrtpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.pkttype {
        body[0] = v;
    }
    if let Some(v) = spec.flags {
        body[1] = v;
    }
    if let Some(v) = spec.irtpport {
        body[2..4].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.seqnum {
        body[4..6].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.irtplen {
        body[8..10].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.checksum {
        body[10..12].copy_from_slice(&v.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
