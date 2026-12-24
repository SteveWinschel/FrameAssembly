//! Raw PPP over Ethernet Type (0x880B) (`pppeth`) Layer 2 wire builder.
//!
//! Standard: IEEE EtherType 0x880B / RFC 1661.

use alloc::vec::Vec;

use crate::ast::PppethSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `pppeth` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xC0, 0x21, 0x01, 0x01, 0x00, 0x08, 0x01, 0x04, 0x05, 0xD4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pppeth` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pppeth_frame(
    ctx: &WireContext<'_>,
    spec: &PppethSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pppproto = spec.pppproto.unwrap_or(0xC021);
    let data = spec.pppdata.as_deref().unwrap_or(&DEFAULT_BODY[2..]);
    let mut body = Vec::with_capacity(2 + data.len() + payload_bytes.len());
    body.extend_from_slice(&pppproto.to_be_bytes());
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x880B,
        &body,
    ))
}
