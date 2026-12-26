//! Xerox XNS Sequenced Packet Protocol (SPP) (`xnsspp`) Layer 2 wire builder.
//!
//! Standard: Xerox Network Systems SPP (EtherType 0x0600, IDP Packet Type 5).

use alloc::vec::Vec;

use crate::ast::XnssppSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `xnsspp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xFF, 0xFF, 0x00, 0x2A, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x40, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

/// Builds a `xnsspp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_xnsspp_frame(
    ctx: &WireContext<'_>,
    spec: &XnssppSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.connctrl {
        body[30] = v;
    }
    if let Some(v) = spec.srcconn {
        body[32..34].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.dstconn {
        body[34..36].copy_from_slice(&v.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x0600,
        &body,
    ))
}
