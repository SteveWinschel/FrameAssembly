//! IEEE 802.1D/802.1Q GARP VLAN Registration Protocol (`gvrp`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.1D-2004 / IEEE 802.1Q.

use crate::ast::GvrpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `gvrp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_gvrp_frame(
    ctx: &WireContext<'_>,
    spec: &GvrpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let protoid = spec.protoid.unwrap_or(1);
    let attrtype = spec.attrtype.unwrap_or(1);
    let attrlen = spec.attrlen.unwrap_or(4);
    let mut event = spec.event.unwrap_or(1);
    if spec.joinempty == Some(true) {
        event = 1;
    }
    if spec.joinin == Some(true) {
        event = 2;
    }
    if spec.leaveempty == Some(true) {
        event = 3;
    }
    if spec.leavein == Some(true) {
        event = 4;
    }
    if spec.leaveall == Some(true) {
        event = 0;
    }
    let vid = spec.vid.unwrap_or(100) & 0x0FFF;
    let endmark = spec.endmark.unwrap_or(0);
    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.extend_from_slice(&[0x42, 0x42, 0x03]);
    body.extend_from_slice(&protoid.to_be_bytes());
    body.push(attrtype);
    body.push(attrlen);
    body.push(event);
    body.extend_from_slice(&vid.to_be_bytes());
    body.push(endmark);
    body.push(0x00);
    let dst_mac = ctx
        .l2
        .dst_mac
        .unwrap_or([0x01, 0x80, 0xC2, 0x00, 0x00, 0x21]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        body.len() as u16,
        &body,
    ))
}
