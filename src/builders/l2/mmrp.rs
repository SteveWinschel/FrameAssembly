//! IEEE 802.1ak/802.1Q Multiple MAC Registration Protocol (`mmrp`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.1ak-2007 / IEEE 802.1Q.

use crate::ast::MmrpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `mmrp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mmrp_frame(
    ctx: &WireContext<'_>,
    spec: &MmrpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let version = spec.version.unwrap_or(0);
    let attrtype = spec.attrtype.unwrap_or(1);
    let attrlen = spec.attrlen.unwrap_or(if attrtype == 2 { 6 } else { 1 });
    let leaveall = u16::from(spec.leaveall.unwrap_or(0) & 0x07);
    let numvals = spec.numvals.unwrap_or(1) & 0x1FFF;
    let service = spec.service.unwrap_or(1);
    let mac = spec.macaddr.unwrap_or([0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]);
    let packed = spec.event1.unwrap_or(1).min(5) * 36
        + spec.event2.unwrap_or(0).min(5) * 6
        + spec.event3.unwrap_or(0).min(5);
    let endmark = spec.endmark.unwrap_or(0);
    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.push(version);
    body.push(attrtype);
    body.push(attrlen);
    body.extend_from_slice(&((leaveall << 13) | numvals).to_be_bytes());
    if attrtype == 2 || attrlen == 6 {
        body.extend_from_slice(&mac);
    } else {
        body.push(service);
    }
    body.push(packed);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&endmark.to_be_bytes());
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88F6,
        &body,
    ))
}
