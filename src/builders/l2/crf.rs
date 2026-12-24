//! IEEE 1722 Clock Reference Format (`crf`) Layer 2 wire builder.
//!
//! Standard: IEEE 1722-2016 Clause 10 (AVTP subtype 0x04).

use alloc::vec::Vec;

use crate::ast::CrfSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `crf` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x04, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `crf` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_crf_frame(
    ctx: &WireContext<'_>,
    spec: &CrfSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(t) = spec.r#type {
        body[3] = t;
    }
    if let Some(len) = spec.crflen {
        let lb = len.to_be_bytes();
        body[16] = lb[0];
        body[17] = lb[1];
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x22F0,
        &body,
    ))
}
