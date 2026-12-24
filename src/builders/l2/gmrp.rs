//! IEEE 802.1D GARP Multicast Registration Protocol (`gmrp`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.1D-2004.

use crate::ast::GmrpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `gmrp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_gmrp_frame(
    ctx: &WireContext<'_>,
    spec: &GmrpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let protoid = spec.protoid.unwrap_or(1);
    let attrtype = spec.attrtype.unwrap_or(2);
    let attrlen = spec.attrlen.unwrap_or(if attrtype == 1 { 8 } else { 3 });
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
    let service = spec.service.unwrap_or(1);
    let groupmac = spec
        .groupmac
        .unwrap_or([0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]);
    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.extend_from_slice(&[0x42, 0x42, 0x03]);
    body.extend_from_slice(&protoid.to_be_bytes());
    body.push(attrtype);
    body.push(attrlen);
    body.push(event);
    if attrtype == 1 {
        body.extend_from_slice(&groupmac);
    } else {
        body.push(service);
    }
    body.extend_from_slice(&[0x00, 0x00]);
    let dst_mac = ctx
        .l2
        .dst_mac
        .unwrap_or([0x01, 0x80, 0xC2, 0x00, 0x00, 0x20]);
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
