//! SERCOS III Industrial Ethernet (`siii`) Layer 2 wire builder.
//!
//! Standard: IEC 61158 / SERCOS III (EtherType 0x88CD).

use alloc::vec::Vec;

use crate::ast::SiiiSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `siii` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `siii` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_siii_frame(
    ctx: &WireContext<'_>,
    spec: &SiiiSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(m) = spec.mstctrl {
        body[0] = m;
    }
    if let Some(p) = spec.phase {
        body[1] = p & 0x0F;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x88CD,
        &body,
    ))
}
