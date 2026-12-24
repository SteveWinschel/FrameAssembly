//! Realtek Echo Protocol (REP) (`realtekrep`) Layer 2 wire builder.
//!
//! Standard: Realtek Layer 2 Protocols (EtherType 0x8899, proto 0x02).

use alloc::vec::Vec;

use crate::ast::RealtekrepSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `realtekrep` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `realtekrep` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_realtekrep_frame(
    ctx: &WireContext<'_>,
    spec: &RealtekrepSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(proto) = spec.proto {
        body[0] = proto;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8899,
        &body,
    ))
}
