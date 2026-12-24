//! 6LoWPAN over Ethernet (0xA0ED) (`sixlowpaneth`) Layer 2 wire builder.
//!
//! Standard: RFC 4944 / EtherType 0xA0ED.

use alloc::vec::Vec;

use crate::ast::SixlowpanethSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `sixlowpaneth` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x41, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3B, 0x40, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `sixlowpaneth` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_sixlowpaneth_frame(
    ctx: &WireContext<'_>,
    spec: &SixlowpanethSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let dispatch = spec.dispatch.unwrap_or(0x41);
    let lpdata = spec.lpdata.as_deref().unwrap_or(&DEFAULT_BODY[1..]);
    let mut body = Vec::with_capacity(1 + lpdata.len() + payload_bytes.len());
    body.push(dispatch);
    body.extend_from_slice(lpdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xA0ED,
        &body,
    ))
}
