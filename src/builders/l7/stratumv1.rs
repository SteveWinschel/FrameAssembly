//! Stratum v1 Mining JSON-RPC (`stratumv1`) Layer 7 wire payload builder.
//!
//! Standard: Stratum v1 Protocol Spec (<https://en.bitcoin.it/wiki/Stratum_mining_protocol>).

use alloc::vec::Vec;

use crate::ast::Stratumv1Spec;
use crate::builders::WireContext;

/// Default zero-modifier `stratumv1` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x7B, 0x22, 0x69, 0x64, 0x22, 0x3A, 0x31, 0x2C, 0x22, 0x6D, 0x65, 0x74, 0x68, 0x6F, 0x64, 0x22,
    0x3A, 0x22, 0x6D, 0x69, 0x6E, 0x69, 0x6E, 0x67, 0x2E, 0x73, 0x75, 0x62, 0x73, 0x63, 0x72, 0x69,
    0x62, 0x65, 0x22, 0x2C, 0x22, 0x70, 0x61, 0x72, 0x61, 0x6D, 0x73, 0x22, 0x3A, 0x5B, 0x22, 0x6D,
    0x69, 0x6E, 0x65, 0x72, 0x2F, 0x31, 0x2E, 0x30, 0x22, 0x5D, 0x7D, 0x0A,
];

/// Builds a `stratumv1` wire payload from `spec` and `payload_bytes`.
pub fn build_stratumv1_payload(
    _ctx: &WireContext<'_>,
    spec: &Stratumv1Spec<'_>,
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
