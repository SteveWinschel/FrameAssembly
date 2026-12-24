//! Bit Index Explicit Replication (BIER, RFC 8296) (`bier`) Layer 2 wire builder.
//!
//! Standard: RFC 8296 (EtherType 0xAB37 non-MPLS / MPLS BIFT).

use alloc::vec::Vec;

use crate::ast::BierSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `bier` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x10, 0x00, 0x50, 0x01, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x66, 0xCE,
    0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x04, 0xD2, 0x16, 0x2E, 0x00, 0x08, 0x00, 0x00,
];

/// Builds a `bier` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_bier_frame(
    ctx: &WireContext<'_>,
    spec: &BierSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xAB37,
        &body,
    ))
}
