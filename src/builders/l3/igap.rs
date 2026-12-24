//! Internet Group Membership Authentication Protocol (`igap`) Layer 3 wire payload builder.
//!
//! Standard: draft-hayashi-igap (IGMP message types 0x41/0x42).

use alloc::vec::Vec;

use crate::ast::IgapSpec;
use crate::builders::WireContext;
use crate::builders::carriers::internet_checksum;

/// Default zero-modifier `igap` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x42, 0x0A, 0xCC, 0xE1, 0xEF, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `igap` wire payload from `spec` and `payload_bytes`.
pub fn build_igap_payload(
    _ctx: &WireContext<'_>,
    spec: &IgapSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(m) = spec.msgtype {
        body[0] = m;
    }
    if let Some(g) = spec.group {
        body[4..8].copy_from_slice(&g.octets());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    if body.len() >= 4 {
        body[2] = 0;
        body[3] = 0;
        let csum = internet_checksum(&body);
        body[2..4].copy_from_slice(&csum.to_be_bytes());
    }
    body
}
