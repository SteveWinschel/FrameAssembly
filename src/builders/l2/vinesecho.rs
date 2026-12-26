//! Banyan VINES Echo (0x0BAF) (`vinesecho`) Layer 2 wire builder.
//!
//! Standard: Banyan VINES Echo (EtherType 0x0BAF).

use alloc::vec::Vec;

use crate::ast::VinesechoSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `vinesecho` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `vinesecho` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_vinesecho_frame(
    ctx: &WireContext<'_>,
    spec: &VinesechoSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let base = spec.echodata.as_deref().unwrap_or(DEFAULT_BODY);
    let mut body = Vec::with_capacity(base.len() + payload_bytes.len());
    body.extend_from_slice(base);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x0BAF,
        &body,
    ))
}
