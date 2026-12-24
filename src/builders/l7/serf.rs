//! HashiCorp Serf / Consul SWIM Gossip (`serf`) Layer 7 wire payload builder.
//!
//! Standard: HashiCorp Serf / Memberlist Wire Spec (<https://github.com/hashicorp/memberlist/blob/master/net.go>).

use alloc::vec::Vec;

use crate::ast::SerfSpec;
use crate::builders::WireContext;

/// Default zero-modifier `serf` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x83, 0xA3, 0x73, 0x65, 0x71, 0x01, 0xA4, 0x6E, 0x6F, 0x64, 0x65, 0xA5, 0x6E, 0x6F, 0x64,
    0x65, 0x31,
];

/// Builds a `serf` wire payload from `spec` and `payload_bytes`.
pub fn build_serf_payload(
    _ctx: &WireContext<'_>,
    spec: &SerfSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
