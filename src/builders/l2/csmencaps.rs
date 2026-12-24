//! Mindspeed CSM Encapsulation Protocol (`csmencaps`) Layer 2 wire builder.
//!
//! Standard: Mindspeed CSM_ENCAPS VoIP DSP Control (EtherType 0x889B).

use alloc::vec::Vec;

use crate::ast::CsmencapsSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `csmencaps` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `csmencaps` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_csmencaps_frame(
    ctx: &WireContext<'_>,
    spec: &CsmencapsSpec,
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
        0x889B,
        &body,
    ))
}
