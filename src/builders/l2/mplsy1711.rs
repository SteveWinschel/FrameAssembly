//! MPLS ITU-T Y.1711 OAM (`mplsy1711`) Layer 2 wire builder.
//!
//! Standard: ITU-T Y.1711 (MPLS OAM Alert Label 14, 44-byte payload).

use alloc::vec::Vec;

use crate::ast::Mplsy1711Spec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `mplsy1711` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0xE1, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mplsy1711` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mplsy1711_frame(
    ctx: &WireContext<'_>,
    spec: &Mplsy1711Spec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(func) = spec.func {
        body[4] = func;
    }
    if let Some(ttsitype) = spec.ttsitype {
        body[5] = ttsitype;
    }
    if let Some(defect) = spec.defect {
        body[6..8].copy_from_slice(&defect.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8847,
        &body,
    ))
}
