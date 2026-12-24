//! IEEE 802.1ak/802.1Q Multiple VLAN Registration Protocol (`mvrp`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.1ak-2007 / IEEE 802.1Q.

use crate::ast::MvrpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `mvrp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mvrp_frame(
    ctx: &WireContext<'_>,
    spec: &MvrpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let version = spec.version.unwrap_or(0);
    let attrtype = spec.attrtype.unwrap_or(1);
    let attrlen = spec.attrlen.unwrap_or(2);
    let leaveall = u16::from(spec.leaveall.unwrap_or(0) & 0x07);
    let numvals = spec.numvals.unwrap_or(1) & 0x1FFF;
    let firstvid = spec.firstvid.unwrap_or(100) & 0x0FFF;
    let e1 = spec.event1.unwrap_or(1).min(5);
    let e2 = spec.event2.unwrap_or(0).min(5);
    let e3 = spec.event3.unwrap_or(0).min(5);
    let packed = e1 * 36 + e2 * 6 + e3;
    let multimsg = spec.multimsg.unwrap_or(false);
    let endmark = spec.endmark.unwrap_or(0);
    let mut body = Vec::with_capacity(20 + payload_bytes.len());
    body.push(version);
    body.push(attrtype);
    body.push(attrlen);
    body.extend_from_slice(&((leaveall << 13) | numvals).to_be_bytes());
    body.extend_from_slice(&firstvid.to_be_bytes());
    body.push(packed);
    body.extend_from_slice(&[0, 0]);
    if multimsg {
        body.push(attrtype);
        body.push(attrlen);
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&(firstvid.wrapping_add(1) & 0x0FFF).to_be_bytes());
        body.push(packed);
        body.extend_from_slice(&[0, 0]);
    }
    body.extend_from_slice(&endmark.to_be_bytes());
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88F5,
        &body,
    ))
}
