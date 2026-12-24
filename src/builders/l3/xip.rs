//! eXpressive Internet Protocol (XIP, 0xC0DE) (`xip`) Layer 2 wire builder.
//!
//! Standard: CMU XIA / XIP (EtherType 0xC0DE).

use alloc::vec::Vec;

use crate::ast::XipSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `xip` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x10, 0x00, 0x00, 0x26, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `xip` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_xip_frame(
    ctx: &WireContext<'_>,
    spec: &XipSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let nxthdr = spec.nxthdr.unwrap_or(0);
    let paylen = spec.paylen.unwrap_or(0x0026);
    let hlim = spec.hlim.unwrap_or(64);
    let xipdata = spec.xipdata.as_deref().unwrap_or(&DEFAULT_BODY[5..]);
    let mut body = Vec::with_capacity(5 + xipdata.len() + payload_bytes.len());
    body.push(version << 4);
    body.push(nxthdr);
    body.extend_from_slice(&paylen.to_be_bytes());
    body.push(hlim);
    body.extend_from_slice(xipdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xC0DE,
        &body,
    ))
}
