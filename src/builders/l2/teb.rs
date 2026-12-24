//! Transparent Ethernet Bridging Frame (0x6558) (`teb`) Layer 2 wire builder.
//!
//! Standard: RFC 1701 / IEEE 802 (EtherType 0x6558).

use alloc::vec::Vec;

use crate::ast::TebSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `teb` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x5E, 0x00, 0x01, 0x01, 0x00, 0x00, 0x5E, 0x00, 0x01, 0x02, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x66, 0xCE, 0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00,
    0x00, 0x02, 0x04, 0xD2, 0x16, 0x2E, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `teb` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_teb_frame(
    ctx: &WireContext<'_>,
    spec: &TebSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let inner = spec.innerframe.as_deref().unwrap_or(DEFAULT_BODY);
    let mut body = Vec::with_capacity(inner.len() + payload_bytes.len());
    body.extend_from_slice(inner);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x6558,
        &body,
    ))
}
