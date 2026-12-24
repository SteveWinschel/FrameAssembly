//! PROFINET Media Redundancy Real-Time (`pnmrrt`) Layer 2 wire builder.
//!
//! Standard: IEC 61158 / PROFINET MRRT (EtherType 0x8892, FrameID 0xFF60).

use alloc::vec::Vec;

use crate::ast::PnmrrtSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `pnmrrt` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xFF, 0x60, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pnmrrt` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pnmrrt_frame(
    ctx: &WireContext<'_>,
    spec: &PnmrrtSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(fid) = spec.frameid {
        let fb = fid.to_be_bytes();
        body[0] = fb[0];
        body[1] = fb[1];
    }
    if let Some(ver) = spec.version {
        body[2] = ver;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8892,
        &body,
    ))
}
