//! Neo4j Bolt Graph Database Protocol (`bolt`) Layer 7 wire payload builder.
//!
//! Standard: Neo4j Bolt Protocol v5 Spec (<https://neo4j.com/docs/bolt/current/bolt/>).

use alloc::vec::Vec;

use crate::ast::BoltSpec;
use crate::builders::WireContext;

/// Builds a `bolt` wire payload from `spec` and `payload_bytes`.
pub fn build_bolt_payload(
    _ctx: &WireContext<'_>,
    spec: &BoltSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + payload_bytes.len());
    out.extend_from_slice(&spec.magic.unwrap_or(0x6060_B017).to_be_bytes());
    out.extend_from_slice(&spec.ver1.unwrap_or(0x0405).to_be_bytes());
    out.extend_from_slice(&spec.ver2.unwrap_or(5).to_be_bytes());
    out.extend_from_slice(&spec.ver3.unwrap_or(4).to_be_bytes());
    out.extend_from_slice(&spec.ver4.unwrap_or(0).to_be_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
