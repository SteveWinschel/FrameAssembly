//! AppleTalk LLAP / EtherTalk Wrapper (0x809B) (`llap`) Layer 2 wire builder.
//!
//! Standard: Inside AppleTalk / EtherType 0x809B.

use alloc::vec::Vec;

use crate::ast::LlapSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `llap` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x02, 0x01, 0x02, 0x00, 0x0D, 0x00, 0x00, 0x01, 0x02, 0x01, 0x02, 0x05, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `llap` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_llap_frame(
    ctx: &WireContext<'_>,
    spec: &LlapSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.dstnode {
        body[0] = v;
    }
    if let Some(v) = spec.srcnode {
        body[1] = v;
    }
    if let Some(v) = spec.llaptype {
        body[2] = v;
    }
    if let Some(v) = spec.ddplen {
        let b = v.to_be_bytes();
        body[3] = b[0];
        body[4] = b[1];
    }
    if let Some(v) = spec.ddptype {
        body[11] = v;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x809B,
        &body,
    ))
}
